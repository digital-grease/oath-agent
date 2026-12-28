//! Remote agents: an agent another host runs, which this one delegates a
//! task.
//!
//! A remote agent is an external integration, recorded as one whose protocol is
//! A2A, and never an [`crate::agent::AgentInstance`]: it holds no grant of this
//! host's, has no view and no budget of its own, and what it says is an
//! assertion. These records say where it is, what its card declared when a
//! person last looked, and which card a person enabled; they grant nothing.
//!
//! A person configures one, in the system's or the person's configuration
//! and never a project's: configuring it is the consent to send it what a
//! delegation names. It takes part only once a person enables it at its card's
//! digest, and a card that changes, or a configuration that does, must be
//! enabled again.

use serde::{Deserialize, Serialize};

use crate::artifact::ContentDigest;
use crate::error::DomainError;
use crate::extension::{Extension, ExtensionStatus};
use crate::ids::{AgentId, ArtifactId, ExtensionId, OperationId, RemoteTaskId, SessionId, TaskId};
use crate::time::Timestamp;

/// The protocol an integration speaks. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IntegrationProtocol {
    /// An MCP server, offering tools.
    Mcp,
    /// A remote agent, taking tasks over A2A 1.0.
    A2a,
    /// Another vendor's agent program, run here in a sandbox and given a whole
    /// task ([`crate::program_agent`]): no protocol on a wire, but what it is
    /// started with and what it prints.
    Program,
}

/// A remote agent's configuration, as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteAgentConfig {
    /// Where its agent card is: HTTPS, or HTTP to a loopback address.
    pub card_url: String,
    /// A credential binding's name, sent with each request to it.
    pub credential: Option<String>,
    /// The header a credential is sent in; a bearer token when unset.
    pub header: Option<String>,
    /// A description of its own, used before the card's.
    pub description: Option<String>,
    /// What its person says of the data it holds: `data = "private"` makes
    /// what it returns taint the task that receives it, and lets a tainted
    /// task send to it without being asked on the taint's account. A remote
    /// agent is configured by the system or the person alone. Unmarked when
    /// absent, and absent from a stored configuration that is unmarked, so one
    /// recorded before this field existed reads back with its own bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<crate::extension::DataClass>,
}

/// What a remote agent's card declared, as the host read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteAgentCard {
    /// The card, stored whole as the host read it.
    pub artifact_id: ArtifactId,
    /// The digest of the card as stored, which a person enables.
    pub digest: ContentDigest,
    /// The name the card gives, cut.
    pub name: String,
    /// The version the card gives, its own and not the protocol's, cut.
    pub version: String,
    /// The description the card gives, cut.
    pub description: String,
    /// The endpoint of the interface the host chose: the first the card
    /// lists that speaks JSON-RPC at the protocol version this host speaks.
    pub endpoint: String,
    /// The interface's tenant, sent with each request, if it names one.
    pub tenant: Option<String>,
    /// The protocol version the interface speaks.
    pub protocol_version: String,
    /// Whether the card says the agent streams a task's updates.
    pub streaming: bool,
    /// When the host read it.
    pub fetched_at: Timestamp,
}

/// A stored remote agent: an integration whose protocol is A2A.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteAgent {
    /// The extension it is.
    pub extension_id: ExtensionId,
    /// Its configured name.
    pub name: String,
    /// Its configuration, as read.
    pub config: RemoteAgentConfig,
    /// Its card, once read, and only while its configuration is the one it
    /// was read under.
    pub card: Option<RemoteAgentCard>,
    /// How many different cards have been recorded for it; 0 before the
    /// first.
    pub card_version: u64,
}

impl RemoteAgent {
    /// Whether it takes part now: only while `extension`, its record, is
    /// `ENABLED` at the digest of the card it has, from any source. A system or
    /// user integration's rule, that it takes part while `AVAILABLE`, does not
    /// apply: configuring a remote agent names where content would go, and a
    /// person must see what is there before anything is sent.
    #[must_use]
    pub fn takes_part(&self, extension: &Extension) -> bool {
        extension.id == self.extension_id
            && extension.status == ExtensionStatus::Enabled
            && self
                .card
                .as_ref()
                .is_some_and(|card| extension.enabled_digest.as_ref() == Some(&card.digest))
    }
}

/// The state a remote task reports, A2A 1.0's own less its unspecified
/// state, converted at the boundary. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemoteTaskState {
    /// Received, not yet begun.
    Submitted,
    /// Being worked on.
    Working,
    /// Waiting for an answer from whoever sent it.
    InputRequired,
    /// Waiting for an authentication this host does not give within a task.
    AuthRequired,
    /// Finished.
    Completed,
    /// Ended in failure.
    Failed,
    /// Cancelled.
    Canceled,
    /// Refused by the remote agent.
    Rejected,
}

impl RemoteTaskState {
    /// Whether the task can change no more.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Canceled | Self::Rejected
        )
    }

    /// Whether the task waits on whoever sent it.
    #[must_use]
    pub const fn is_interrupted(self) -> bool {
        matches!(self, Self::InputRequired | Self::AuthRequired)
    }
}

/// How a remote task ended, as this host recorded it. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemoteTaskEnding {
    /// The remote agent reported a state that ends it.
    Finished,
    /// The remote agent answered the send at once with a message and no
    /// task, so nothing went on (A2A 1.0).
    Replied,
    /// The remote agent asked for an authentication this host does not
    /// give within a task.
    NeedsAuthentication,
    /// Its wall time ran out, and the host asked the remote agent to cancel
    /// it.
    OutOfTime,
    /// The delegating agent, its task, its session or a person cancelled
    /// it, and the host asked the remote agent.
    Cancelled,
    /// It asked a question its delegating turn ended without answering, and
    /// the host asked the remote agent to cancel it.
    Unanswered,
    /// The remote agent said it no longer knows the task, when asked for it:
    /// what became of it cannot be learned.
    Lost,
    /// The send never reached the remote agent, or the remote agent refused
    /// it: nothing went on.
    NotTaken,
    /// The send may have reached the remote agent and its answer was lost:
    /// its operation is `UNKNOWN`, and nothing is followed, since the remote
    /// agent's identity for the task was never learned.
    Unknown,
}

impl RemoteTaskEnding {
    /// Every ending, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Finished,
            Self::Replied,
            Self::NeedsAuthentication,
            Self::OutOfTime,
            Self::Cancelled,
            Self::Unanswered,
            Self::Lost,
            Self::NotTaken,
            Self::Unknown,
        ]
    }

    /// Whether a task that ended this way ever had the remote agent's
    /// identity: one that was taken as a task did, and one that was not
    /// taken, was lost or was answered by a message did not.
    #[must_use]
    pub const fn was_a_task(self) -> bool {
        !matches!(self, Self::Replied | Self::NotTaken | Self::Unknown)
    }
}

/// A task delegated to a remote agent: what this host sent, where, and what the
/// remote agent has said of it.
///
/// Not an [`crate::agent::AgentInstance`]: it holds no grant of this host's,
/// no view and no model slot. `task_id` is the local task carrying the
/// delegation's contract, and `operation_id` the send that created it,
/// `NON_IDEMPOTENT_AMBIGUOUS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteTask {
    /// This host's identity for it.
    pub id: RemoteTaskId,
    /// The remote agent, an integration whose protocol is A2A.
    pub integration_id: ExtensionId,
    /// The local task carrying the delegation's contract.
    pub task_id: TaskId,
    /// The send that created it.
    pub operation_id: OperationId,
    /// The agent that delegated it, the root agent of its session.
    pub requested_by_agent_id: AgentId,
    /// The session it was delegated in.
    pub session_id: SessionId,
    /// The remote agent's identity for it, once its answer to the send is
    /// known: absent for a send not taken, one whose answer was lost, and
    /// one answered with a message.
    pub remote_id: Option<String>,
    /// The context the remote agent placed it in, if it named one.
    pub context_id: Option<String>,
    /// The state the remote agent last reported; absent until it reports
    /// one.
    pub state: Option<RemoteTaskState>,
    /// How it ended, once it has.
    pub ending: Option<RemoteTaskEnding>,
    /// When it was recorded, before the send.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
    /// When it ended.
    pub ended_at: Option<Timestamp>,
}

impl RemoteTask {
    /// The longest identity a remote agent may give a task or a context, in
    /// bytes. **Provisional**: a remote agent's identities are opaque
    /// strings of its choosing, and every one this host keeps or sends back
    /// is bounded; 256 bytes holds any UUID, ULID or path-like name with
    /// room, and an answer naming a longer one is refused as malformed
    /// rather than cut, since a cut identity would name another task.
    pub const MAX_REMOTE_ID_BYTES: usize = 256;

    /// Whether it is still followed: taken as a task, and not ended.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.ended_at.is_none() && self.remote_id.is_some()
    }

    /// Refuse a record that contradicts itself.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`].
    pub fn validate(&self) -> Result<(), DomainError> {
        let malformed = |field, reason| Err(DomainError::Malformed { field, reason });
        for (field, id) in [
            ("remote_task.remote_id", &self.remote_id),
            ("remote_task.context_id", &self.context_id),
        ] {
            if let Some(id) = id
                && (id.is_empty() || id.len() > Self::MAX_REMOTE_ID_BYTES)
            {
                return malformed(field, "a remote identity is 1 to 256 bytes");
            }
        }
        if self.context_id.is_some() && self.remote_id.is_none() {
            return malformed(
                "remote_task.context_id",
                "a context is known only with the remote agent's task",
            );
        }
        if self.remote_id.is_some() != self.state.is_some() {
            return malformed(
                "remote_task.state",
                "a task the remote agent took has the state it reported, and only one it took",
            );
        }
        if self.ending.is_some() != self.ended_at.is_some() {
            return malformed(
                "remote_task.ended_at",
                "a remote task that ended says how, and only one that ended",
            );
        }
        if self.ending.is_none() && self.state.is_some_and(RemoteTaskState::is_terminal) {
            return malformed(
                "remote_task.ending",
                "a remote task in a state that ends it has ended",
            );
        }
        if let Some(ending) = self.ending {
            if ending.was_a_task() != self.remote_id.is_some() {
                return malformed(
                    "remote_task.ending",
                    "a remote task ended as a task has the remote agent's identity, \
                     and one never taken as a task has none",
                );
            }
            if ending == RemoteTaskEnding::Finished
                && !self.state.is_some_and(RemoteTaskState::is_terminal)
            {
                return malformed(
                    "remote_task.ending",
                    "a remote task the remote agent finished is in a state that ends it",
                );
            }
        }
        if self.updated_at < self.created_at
            || self.ended_at.is_some_and(|ended| ended < self.created_at)
        {
            return malformed(
                "remote_task.updated_at",
                "a remote task changes after it is created",
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::DigestAlgorithm;
    use crate::extension::{ExtensionClass, ExtensionIdentity, ExtensionSource};
    use crate::testing::DeterministicWorld;

    fn digest(byte: u8) -> ContentDigest {
        ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
    }

    fn extension(id: ExtensionId) -> Extension {
        Extension {
            id,
            identity: ExtensionIdentity {
                class: ExtensionClass::ExternalIntegration,
                publisher: "user".into(),
                name: "reviewer".into(),
                version: "0".into(),
                digest: digest(1),
            },
            source: ExtensionSource::User,
            location: "/home/x/.config/oath/integrations/reviewer.toml".into(),
            workspace_id: None,
            session_id: None,
            status: ExtensionStatus::Available,
            enabled_digest: None,
            installed_identity: None,
            created_at: Timestamp::from_unix_nanos(0).unwrap(),
            updated_at: Timestamp::from_unix_nanos(0).unwrap(),
        }
    }

    // A person's own remote agent waits for their enable at its card's digest,
    // and a card that changes takes it out.
    #[test]
    fn a_remote_agent_takes_part_only_enabled_at_its_cards_digest() {
        let world = DeterministicWorld::new(1);
        let id: ExtensionId = world.next_id();
        let mut record = extension(id);
        let mut agent = RemoteAgent {
            extension_id: id,
            name: "reviewer".into(),
            config: RemoteAgentConfig {
                card_url: "https://agent.example/.well-known/agent-card.json".into(),
                credential: None,
                header: None,
                description: None,
                data: None,
            },
            card: None,
            card_version: 0,
        };
        assert!(!agent.takes_part(&record), "available, with no card");
        record.status = ExtensionStatus::Enabled;
        record.enabled_digest = Some(digest(2));
        assert!(!agent.takes_part(&record), "enabled, with no card");
        agent.card = Some(RemoteAgentCard {
            artifact_id: world.next_id(),
            digest: digest(2),
            name: "Reviewer".into(),
            version: "1".into(),
            description: String::new(),
            endpoint: "https://agent.example/a2a".into(),
            tenant: None,
            protocol_version: "1.0".into(),
            streaming: false,
            fetched_at: Timestamp::from_unix_nanos(0).unwrap(),
        });
        assert!(agent.takes_part(&record));
        agent.card.as_mut().unwrap().digest = digest(3);
        assert!(!agent.takes_part(&record), "a changed card");
    }

    fn remote_task(world: &DeterministicWorld) -> RemoteTask {
        let at = Timestamp::from_unix_nanos(0).unwrap();
        RemoteTask {
            id: world.next_id(),
            integration_id: world.next_id(),
            task_id: world.next_id(),
            operation_id: world.next_id(),
            requested_by_agent_id: world.next_id(),
            session_id: world.next_id(),
            remote_id: None,
            context_id: None,
            state: None,
            ending: None,
            created_at: at,
            updated_at: at,
            ended_at: None,
        }
    }

    // The remote agent's identity is present once its answer to the send is
    // known, and absent for a send whose answer was lost, which is never
    // followed.
    #[test]
    fn a_remote_task_is_followed_only_once_the_remote_agent_named_it() {
        let world = DeterministicWorld::new(2);
        let mut task = remote_task(&world);
        task.validate().unwrap();
        assert!(!task.is_open(), "sent, its answer not yet known");
        task.remote_id = Some("task-1".into());
        assert!(task.validate().is_err(), "named, with no state");
        task.state = Some(RemoteTaskState::Working);
        task.validate().unwrap();
        assert!(task.is_open());
        task.state = Some(RemoteTaskState::Completed);
        assert!(task.validate().is_err(), "finished, and not ended");
        task.ending = Some(RemoteTaskEnding::Finished);
        task.ended_at = Some(task.created_at);
        task.validate().unwrap();
        assert!(!task.is_open());

        let mut lost = remote_task(&world);
        lost.ending = Some(RemoteTaskEnding::Unknown);
        lost.ended_at = Some(lost.created_at);
        lost.validate().unwrap();
        lost.remote_id = Some("task-2".into());
        lost.state = Some(RemoteTaskState::Working);
        assert!(
            lost.validate().is_err(),
            "a lost send never learned an identity"
        );
    }

    #[test]
    fn a_remote_identity_is_bounded_and_a_context_needs_its_task() {
        let world = DeterministicWorld::new(3);
        let mut task = remote_task(&world);
        task.remote_id = Some("x".repeat(RemoteTask::MAX_REMOTE_ID_BYTES));
        task.state = Some(RemoteTaskState::Submitted);
        task.validate().unwrap();
        task.remote_id = Some("x".repeat(RemoteTask::MAX_REMOTE_ID_BYTES + 1));
        assert!(task.validate().is_err());
        let mut context = remote_task(&world);
        context.context_id = Some("ctx".into());
        assert!(context.validate().is_err());
    }

    #[test]
    fn a_remote_tasks_terminal_and_interrupted_states() {
        use RemoteTaskState::*;
        for state in [Completed, Failed, Canceled, Rejected] {
            assert!(state.is_terminal() && !state.is_interrupted());
        }
        for state in [InputRequired, AuthRequired] {
            assert!(state.is_interrupted() && !state.is_terminal());
        }
        for state in [Submitted, Working] {
            assert!(!state.is_interrupted() && !state.is_terminal());
        }
    }
}
