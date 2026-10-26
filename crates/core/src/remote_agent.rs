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
use crate::extension::{Extension, ExtensionStatus};
use crate::ids::{ArtifactId, ExtensionId};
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
