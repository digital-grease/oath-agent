//! Remote agents' host side: reading a remote agent's card and keeping it.
//!
//! A remote agent is configured by the system or the person, and takes part
//! only once a person enables it at its card's digest. Its card is read when
//! a person asks, so that they see it before enabling it; a card that
//! differs from the one recorded is kept, and one a person had enabled at
//! another digest is disabled with it.
//!
//! Reading a card sends nothing of a session's: it is a GET of a public
//! document at the address the configuration names, without the remote
//! agent's credential, which only its interface is ever sent.

use std::sync::Arc;

use oath_extensions::a2a::{Card, record};
use oath_extensions::http::HttpClient;
use oath_store::artifact::ArtifactStore;
use oath_store::repository::extension as extension_repo;

use crate::error::{RuntimeError, RuntimeResult};
use crate::extensions::ExtensionHost;

/// How a host reads remote agents' cards and keeps them.
#[derive(Clone)]
pub struct RemoteReach {
    /// Where a card is kept, whole.
    pub(crate) artifacts: Arc<dyn ArtifactStore>,
    /// How a card is fetched.
    pub(crate) http: Arc<dyn HttpClient>,
}

impl std::fmt::Debug for RemoteReach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteReach").finish_non_exhaustive()
    }
}

/// A card read, and what recording it did.
#[derive(Debug, Clone)]
pub struct FetchedCard {
    /// The card, as a person is shown it.
    pub card: Card,
    /// What recording it did.
    pub recorded: record::Recorded,
}

impl ExtensionHost {
    /// Read the card of the remote agent `extension_id` and record it: one that
    /// differs from the card recorded is kept, and a person's enable at another
    /// card's digest is undone with it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::NotFound`] for an extension that is not a
    /// remote agent, and [`RuntimeError::Refused`] for a card that could not
    /// be read or used, saying why.
    pub async fn fetch_card(
        &self,
        extension_id: oath_core::ids::ExtensionId,
    ) -> RuntimeResult<FetchedCard> {
        let reach = self.remote.as_ref().ok_or_else(|| {
            RuntimeError::Refused("this host reads no remote agent's card".into())
        })?;
        let agent = extension_repo::get_remote_agent(&self.db.reader()?, extension_id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("remote agent {extension_id}")))?;
        let card = oath_extensions::a2a::card::fetch(&reach.http, &agent.config.card_url)
            .await
            .map_err(|error| {
                RuntimeError::Refused(format!("remote agent {}: {error}", agent.name))
            })?;
        let recorded = record::record(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            reach.artifacts.as_ref(),
            extension_id,
            &agent.config,
            &card,
        )
        .map_err(|error| match error {
            record::RecordError::Store(error) => RuntimeError::Store(error),
            other => RuntimeError::Refused(other.to_string()),
        })?;
        Ok(FetchedCard { card, recorded })
    }
}
