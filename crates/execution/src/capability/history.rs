//! History's authority.
//!
//! An agent pages its own session's past back in with `history.read`, a
//! capability of the `history` namespace. Reading what happened is a permission
//! of its own, apart from reading a stored artifact, so a grant can withhold
//! one without the other. The tools' work is the runtime's, which holds the
//! ledger; their authority is decided here, through the broker every other
//! capability goes through.

use std::sync::Arc;

use oath_core::capability::Capability;

use super::{Authorization, CapabilityContext};
use crate::broker::CapabilityBroker;
use crate::error::CapabilityResult;

/// The capability that reads a session's history.
#[must_use]
pub fn read_capability() -> Capability {
    "history.read"
        .parse()
        .expect("history.read is a valid capability")
}

/// The capability that reads the metadata of every session in the data
/// directory, for the eval agent alone: read-only, granted only by the host,
/// and never delegated.
#[must_use]
pub fn mine_capability() -> Capability {
    "history.mine"
        .parse()
        .expect("history.mine is a valid capability")
}

/// Deciding history's authority, behind the broker.
pub trait HistoryCapability: Send + Sync + std::fmt::Debug {
    /// Authorize reading history (`history.read`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Authorize mining the person's sessions' metadata (`history.mine`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_mine(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;
}

/// Refuse unless `authorization` covers mining: what the runtime checks
/// again before it reads another session for the eval agent.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_mine(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[mine_capability()])
}

/// Refuse unless `authorization` covers reading history: what the runtime
/// checks again before it reads for an agent.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_read(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[read_capability()])
}

/// The broker's decision, and nothing else: the ledger is the runtime's.
#[derive(Debug)]
pub struct BrokeredHistory {
    broker: Arc<dyn CapabilityBroker>,
}

impl BrokeredHistory {
    /// Deciding through `broker`.
    #[must_use]
    pub fn new(broker: Arc<dyn CapabilityBroker>) -> Self {
        Self { broker }
    }
}

impl HistoryCapability for BrokeredHistory {
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[read_capability()])
    }

    fn authorize_mine(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[mine_capability()])
    }
}
