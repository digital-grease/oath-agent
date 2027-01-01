//! Authority over reading how oath itself is set up.
//!
//! A session's own agent answers what its person asks of oath: what a setting
//! does, what holds here and why, and why something was refused. That is read
//! with `settings.read`, a permission of its own, so that a grant can withhold
//! it from an agent that otherwise reads whatever its session has. It reads
//! and never changes one. The work is the runtime's, which holds the
//! configuration; whether it may be done is decided here, through the broker
//! every other capability goes through.

use std::sync::Arc;

use oath_core::capability::Capability;

use super::{Authorization, CapabilityContext};
use crate::broker::CapabilityBroker;
use crate::error::CapabilityResult;

/// The capability that reads how oath is set up.
#[must_use]
pub fn read_capability() -> Capability {
    "settings.read"
        .parse()
        .expect("settings.read is a valid capability")
}

/// Deciding who reads it, behind the broker.
pub trait SettingsCapability: Send + Sync + std::fmt::Debug {
    /// Authorize reading how oath is set up (`settings.read`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;
}

/// Refuse unless `authorization` covers reading how oath is set up: what the
/// runtime checks again before it reads for an agent.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_read(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[read_capability()])
}

/// The broker's decision, and nothing else: the configuration is the runtime's.
#[derive(Debug)]
pub struct BrokeredSettings {
    broker: Arc<dyn CapabilityBroker>,
}

impl BrokeredSettings {
    /// Deciding through `broker`.
    #[must_use]
    pub fn new(broker: Arc<dyn CapabilityBroker>) -> Self {
        Self { broker }
    }
}

impl SettingsCapability for BrokeredSettings {
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[read_capability()])
    }
}
