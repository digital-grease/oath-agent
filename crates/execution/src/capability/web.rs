//! The web's authority: searching it.
//!
//! A search is asked by the runtime, of a service or of a model whose provider searches.
//! Its words go to whoever answers, so it is authorized over that one by name, and a person
//! asked about one is asked about no other.

use std::sync::Arc;

use oath_core::capability::{Capability, ResourceScope};

use super::{Authorization, CapabilityContext};
use crate::broker::CapabilityBroker;
use crate::error::CapabilityResult;

/// The capability that searches the web.
#[must_use]
pub fn search_capability() -> Capability {
    "web.search"
        .parse()
        .expect("web.search is a valid capability")
}

/// Deciding the web's authority, behind the broker.
pub trait WebCapability: Send + Sync + std::fmt::Debug {
    /// Authorize a search `by` answers (`web.search`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses, and
    /// [`crate::CapabilityError::ApprovalRequired`] where a person is to be asked.
    fn authorize_search(
        &self,
        context: &CapabilityContext,
        by: &str,
    ) -> CapabilityResult<Authorization>;
}

/// Refuse unless `authorization` covers a search: what the runtime checks again before it
/// asks anybody.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_search(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[search_capability()])
}

/// The broker's decision, and nothing else.
#[derive(Debug)]
pub struct BrokeredWeb {
    broker: Arc<dyn CapabilityBroker>,
}

impl BrokeredWeb {
    /// Deciding through `broker`.
    #[must_use]
    pub fn new(broker: Arc<dyn CapabilityBroker>) -> Self {
        Self { broker }
    }
}

impl WebCapability for BrokeredWeb {
    fn authorize_search(
        &self,
        context: &CapabilityContext,
        by: &str,
    ) -> CapabilityResult<Authorization> {
        context.authorize_scoped(
            self.broker.as_ref(),
            &search_capability(),
            ResourceScope::Search { by: by.to_owned() },
        )
    }
}
