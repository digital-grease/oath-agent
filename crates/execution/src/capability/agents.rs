//! Delegation's authority.
//!
//! `agents.spawn` authorizes the model's `agents.delegate` and `agents.join`,
//! and `agents.cancel` authorizes `agents.cancel`; each reaches only the
//! caller's own children. What a child may hold is decided apart from this,
//! by deriving its grants from its parent's ([`crate::delegation`]): holding
//! `agents.spawn` lets an agent ask for a child, never gives the child
//! anything. The work of admitting, running and joining is the runtime's; the
//! authority is decided here, through the broker every other capability goes
//! through.

use std::sync::Arc;

use oath_core::capability::Capability;

use super::{Authorization, CapabilityContext};
use crate::broker::CapabilityBroker;
use crate::error::CapabilityResult;

/// The capability that delegates to a child and joins it.
#[must_use]
pub fn spawn_capability() -> Capability {
    "agents.spawn"
        .parse()
        .expect("agents.spawn is a valid capability")
}

/// The capability that cancels a child.
#[must_use]
pub fn cancel_capability() -> Capability {
    "agents.cancel"
        .parse()
        .expect("agents.cancel is a valid capability")
}

/// Deciding delegation's authority, behind the broker.
pub trait AgentsCapability: Send + Sync + std::fmt::Debug {
    /// Authorize delegating to, or joining, a child (`agents.spawn`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_spawn(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Authorize cancelling a child (`agents.cancel`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_cancel(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Authorize `changeset.publish` of `changeset_id` for `context`:
    /// `workspace.publish` over the workspace it names, which a change set's
    /// target must be. By default the host's built-in rule asks the person
    /// first, and a person's standing answer waives that only for a change set
    /// whose latest pass has evidence.
    ///
    /// # Errors
    ///
    /// The broker's refusal, or that an approval is required.
    fn authorize_publish(
        &self,
        context: &CapabilityContext,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> CapabilityResult<Authorization>;

    /// Authorize `agents.message` for `context`: a message between a parent
    /// and one of its own children, the recipient checked by the host.
    ///
    /// # Errors
    ///
    /// The broker's refusal.
    fn authorize_message(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;
}

/// The capability messaging needs.
#[must_use]
pub fn message_capability() -> Capability {
    "agents.message"
        .parse()
        .expect("agents.message is a valid capability")
}

/// Refuse unless `authorization` covers delegating: what the runtime checks
/// again before it admits a child.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_spawn(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[spawn_capability()])
}

/// Refuse unless `authorization` covers cancelling a child.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_cancel(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[cancel_capability()])
}

/// Refuse unless `authorization` covers messaging.
///
/// # Errors
///
/// [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_message(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[message_capability()])
}

/// The broker's decision, and nothing else: the agents are the runtime's.
#[derive(Debug)]
pub struct BrokeredAgents {
    broker: Arc<dyn CapabilityBroker>,
}

impl BrokeredAgents {
    /// Deciding through `broker`.
    #[must_use]
    pub fn new(broker: Arc<dyn CapabilityBroker>) -> Self {
        Self { broker }
    }
}

impl AgentsCapability for BrokeredAgents {
    fn authorize_spawn(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[spawn_capability()])
    }

    fn authorize_cancel(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[cancel_capability()])
    }

    fn authorize_message(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[message_capability()])
    }

    fn authorize_publish(
        &self,
        context: &CapabilityContext,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> CapabilityResult<Authorization> {
        context.authorize_publication(
            self.broker.as_ref(),
            crate::broker::Publication::by_agent(changeset_id),
        )
    }
}
