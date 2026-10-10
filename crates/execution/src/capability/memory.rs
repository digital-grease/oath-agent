//! Memory's authority.
//!
//! An agent reads memory with `memory.read` and proposes with
//! `memory.propose`; nothing else about memory is an agent's. Curation is the
//! host's, and pinning, correcting and forgetting are a person's acts, decided
//! by peer identity rather than granted. The memory tools' work is the
//! runtime's, which holds memory; their authority is decided here, through the
//! broker every other capability goes through, so a direct tool and Python
//! reaching memory later cannot use different privilege systems.

use std::sync::Arc;

use oath_core::capability::Capability;

use super::{Authorization, CapabilityContext};
use crate::broker::CapabilityBroker;
use crate::error::CapabilityResult;

/// The capability that reads memory.
#[must_use]
pub fn read_capability() -> Capability {
    "memory.read"
        .parse()
        .expect("memory.read is a valid capability")
}

/// The capability that proposes memory.
#[must_use]
pub fn propose_capability() -> Capability {
    "memory.propose"
        .parse()
        .expect("memory.propose is a valid capability")
}

/// The capability that writes the agent's own working memory.
#[must_use]
pub fn note_capability() -> Capability {
    "memory.note"
        .parse()
        .expect("memory.note is a valid capability")
}

/// Deciding memory's authority, behind the broker.
pub trait MemoryCapability: Send + Sync + std::fmt::Debug {
    /// Authorize reading memory (`memory.read`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Authorize proposing memory (`memory.propose`).
    ///
    /// # Errors
    ///
    /// As [`MemoryCapability::authorize_read`].
    fn authorize_propose(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Authorize noting in the agent's own working memory (`memory.note`).
    ///
    /// # Errors
    ///
    /// As [`MemoryCapability::authorize_read`].
    fn authorize_note(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;
}

/// Refuse unless `authorization` covers reading memory: what the runtime's
/// memory host checks before it reads for an agent.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_read(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[read_capability()])
}

/// Refuse unless `authorization` covers proposing memory.
///
/// # Errors
///
/// As [`require_read`].
pub fn require_propose(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[propose_capability()])
}

/// Refuse unless `authorization` covers noting in working memory.
///
/// # Errors
///
/// As [`require_read`].
pub fn require_note(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[note_capability()])
}

/// The broker's decision, and nothing else: memory is the runtime's to read.
#[derive(Debug)]
pub struct BrokeredMemory {
    broker: Arc<dyn CapabilityBroker>,
}

impl BrokeredMemory {
    /// Deciding through `broker`.
    #[must_use]
    pub fn new(broker: Arc<dyn CapabilityBroker>) -> Self {
        Self { broker }
    }
}

impl MemoryCapability for BrokeredMemory {
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[read_capability()])
    }

    fn authorize_propose(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[propose_capability()])
    }

    fn authorize_note(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[note_capability()])
    }
}
