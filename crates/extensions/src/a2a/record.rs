//! A remote agent's card, recorded.
//!
//! A card read that differs from the one recorded, or is the first, is
//! stored whole as an artifact and recorded with `integration.card.recorded`;
//! one the same as the card recorded changes nothing. A remote agent a
//! person enabled at another card's digest is disabled in the same commit,
//! by `extension.disabled` with the cause `DIGEST_CHANGED`, until a person
//! looks at the new card and enables it.

use oath_core::artifact::ArtifactKind;
use oath_core::event::{
    DisableCause, DomainEvent, ExtensionDisabled, IntegrationCardRecorded, NewEvent, StreamRef,
};
use oath_core::extension::{Extension, ExtensionStatus};
use oath_core::ids::ExtensionId;
use oath_core::remote_agent::{RemoteAgent, RemoteAgentCard, RemoteAgentConfig};
use oath_core::time::Clock;
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::extension as extension_repo;
use oath_store::{Database, EventWriter, StateMutation, StoreError};

use super::card::Card;

/// Why a card was not recorded.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecordError {
    /// No remote agent has that id.
    #[error("extension {0} is not a remote agent known to this host")]
    NotARemoteAgent(ExtensionId),
    /// The remote agent's configuration changed while its card was read:
    /// the card was read under the old one, and is not its.
    #[error("the remote agent's configuration changed while its card was read; read it again")]
    ConfigurationChanged,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What a recording did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// The remote agent, as now recorded.
    pub agent: RemoteAgent,
    /// Its extension, as now recorded.
    pub extension: Extension,
    /// Whether the card differed from the one recorded, or was the first.
    pub changed: bool,
    /// Whether a person's enable at another card was undone.
    pub disabled: bool,
}

/// Record `card`, read from the remote agent `extension_id` under `config`.
///
/// # Errors
///
/// Returns [`RecordError`] naming what stopped it.
pub fn record(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    artifacts: &dyn ArtifactStore,
    extension_id: ExtensionId,
    config: &RemoteAgentConfig,
    card: &Card,
) -> Result<Recorded, RecordError> {
    let reader = db.reader()?;
    let (Some(mut extension), Some(mut agent)) = (
        extension_repo::get(&reader, extension_id)?,
        extension_repo::get_remote_agent(&reader, extension_id)?,
    ) else {
        return Err(RecordError::NotARemoteAgent(extension_id));
    };
    drop(reader);
    if agent.config != *config {
        return Err(RecordError::ConfigurationChanged);
    }
    if agent
        .card
        .as_ref()
        .is_some_and(|recorded| recorded.digest == card.digest)
    {
        return Ok(Recorded {
            agent,
            extension,
            changed: false,
            disabled: false,
        });
    }
    let stored = artifacts.put(
        &card.canonical,
        PutRequest::new(ArtifactKind::Blob, "application/json"),
    )?;
    let now = clock.now();
    let recorded = RemoteAgentCard {
        artifact_id: stored.id,
        digest: card.digest.clone(),
        name: card.name.clone(),
        version: card.version.clone(),
        description: card.description.clone(),
        endpoint: card.interface.url.clone(),
        tenant: card.interface.tenant.clone(),
        protocol_version: card.interface.protocol_version.clone(),
        streaming: card.streaming,
        fetched_at: now,
    };
    agent.card = Some(recorded.clone());
    agent.card_version += 1;
    let stream = StreamRef::extension(extension_id);
    let mut commits = vec![(
        NewEvent::builder(
            stream.clone(),
            now,
            DomainEvent::IntegrationCardRecorded(IntegrationCardRecorded {
                extension_id,
                identity: extension.identity.clone(),
                card: recorded,
                card_version: agent.card_version,
            }),
        )
        .build(),
        vec![StateMutation::RecordRemoteAgent(Box::new(agent.clone()))],
    )];
    let disabled = extension.status == ExtensionStatus::Enabled
        && extension.enabled_digest.as_ref() != Some(&card.digest);
    if disabled {
        extension.status = ExtensionStatus::Disabled;
        extension.updated_at = now;
        commits.push((
            NewEvent::builder(
                stream,
                now,
                DomainEvent::ExtensionDisabled(ExtensionDisabled {
                    extension_id,
                    identity: extension.identity.clone(),
                    cause: DisableCause::DigestChanged,
                    disabled_by: None,
                }),
            )
            .build(),
            vec![StateMutation::RecordExtension(Box::new(extension.clone()))],
        ));
    }
    writer.commit_all(commits)?;
    Ok(Recorded {
        agent,
        extension,
        changed: true,
        disabled,
    })
}
