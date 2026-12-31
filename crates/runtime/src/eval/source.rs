//! Reading canonical records for export, and nothing else.
//!
//! Exporters are read-only against production records. [`ReadOnlyStore`] is how
//! that is enforced rather than promised. It holds the database, the ledger
//! reader and the artifact store, and exposes only reads: an exporter handed
//! one has no path to the event writer, to a state mutation, or to
//! `ArtifactStore::put` and `delete`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use oath_core::artifact::Artifact;
use oath_core::context::ContextManifest;
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::{ArtifactId, ContextManifestId, EventId, SessionId, TaskId};
use oath_core::session::Session;
use oath_store::artifact::{ArtifactCatalog, ArtifactStore, SqliteArtifactCatalog, content_digest};
use oath_store::repository::{inference as inference_repo, session as session_repo};
use oath_store::{Database, EventQuery, EventStore, SqliteEventStore, StoreError, StoreResult};
use oath_telemetry::trace::{ArtifactState, SourceArtifact, SourceRecords};

use super::EvalError;

/// Read access to the canonical store, with no way to write.
#[derive(Debug)]
pub struct ReadOnlyStore {
    db: Arc<Database>,
    events: SqliteEventStore,
    catalog: SqliteArtifactCatalog,
    artifacts: Arc<dyn ArtifactStore>,
}

impl ReadOnlyStore {
    /// Whether `artifact_id` holds a working-memory note's words, which a
    /// trace never discloses.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn holds_note(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
    ) -> oath_store::StoreResult<bool> {
        oath_store::repository::working_memory::holds_note(&self.db.reader()?, artifact_id)
    }

    /// A read-only view over `db`, its ledger, and its artifacts.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        events: SqliteEventStore,
        artifacts: Arc<dyn ArtifactStore>,
    ) -> Self {
        Self {
            catalog: SqliteArtifactCatalog::new(Arc::clone(&db)),
            db,
            events,
            artifacts,
        }
    }

    /// A read-only view over the lab whose store is at `root`, as it is,
    /// creating and migrating nothing.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if there is no store there at this build's
    /// schema.
    pub fn open_lab(root: &std::path::Path) -> StoreResult<Self> {
        let db = Arc::new(Database::open_existing(oath_store::DatabaseConfig::new(
            root.join(oath_store::paths::DATABASE_FILE),
        ))?);
        let events = SqliteEventStore::new(
            Arc::clone(&db),
            Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        );
        let artifacts: Arc<dyn ArtifactStore> =
            Arc::new(oath_store::artifact::LocalCasArtifactStore::open_existing(
                root.join(oath_store::paths::ARTIFACT_DIR),
                Arc::clone(&db),
                Arc::new(oath_core::time::SystemClock),
            ));
        Ok(Self::new(db, events, artifacts))
    }

    /// The lab's database, for this module's own reads of current state.
    pub(crate) const fn database(&self) -> &Arc<Database> {
        &self.db
    }

    /// The ledger, read-only: what a lab's runs spent, and what a mining
    /// lab's agent did.
    pub const fn events(&self) -> &SqliteEventStore {
        &self.events
    }

    /// The session record, if it still exists.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn session(&self, session_id: SessionId) -> StoreResult<Option<Session>> {
        session_repo::get(&self.db.reader()?, session_id)
    }

    /// One event, if it is still in the ledger.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn event(&self, event_id: EventId) -> StoreResult<Option<EventEnvelope>> {
        self.events.read_one(event_id)
    }

    /// Which of `ids` are still in the ledger.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if a read fails.
    pub fn existing_events(&self, ids: &BTreeSet<EventId>) -> StoreResult<BTreeSet<EventId>> {
        let mut out = BTreeSet::new();
        for id in ids {
            if self.events.read_one(*id)?.is_some() {
                out.insert(*id);
            }
        }
        Ok(out)
    }

    /// An artifact's catalogue entry, if it is still catalogued.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn artifact(&self, artifact_id: ArtifactId) -> StoreResult<Option<Artifact>> {
        self.catalog.get(artifact_id)
    }

    /// An artifact's condition now.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the catalogue cannot be read. A missing or
    /// corrupt artifact is a state, not an error.
    pub fn artifact_state(
        &self,
        artifact_id: ArtifactId,
    ) -> StoreResult<(Option<Artifact>, ArtifactState)> {
        let Some(meta) = self.catalog.get(artifact_id)? else {
            return Ok((None, ArtifactState::Unavailable));
        };
        // Purged: the record, digest and metadata remain and the bytes do not.
        // Unavailable, with the metadata still returned.
        if meta.content_state == oath_core::artifact::ArtifactContentState::Purged {
            return Ok((Some(meta), ArtifactState::Unavailable));
        }
        if !self.artifacts.exists(artifact_id)? {
            return Ok((Some(meta), ArtifactState::Unavailable));
        }
        let state = match self.artifacts.verify(artifact_id) {
            Ok(()) => ArtifactState::Available,
            Err(StoreError::ArtifactCorrupt { .. }) => ArtifactState::DigestMismatch,
            Err(StoreError::NotFound { .. } | StoreError::ArtifactPurged { .. }) => {
                ArtifactState::Unavailable
            }
            Err(other) => return Err(other),
        };
        Ok((Some(meta), state))
    }

    /// An artifact's bytes.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if it is gone.
    pub fn artifact_bytes(&self, artifact_id: ArtifactId) -> StoreResult<Vec<u8>> {
        self.artifacts.get(artifact_id)
    }

    /// Everything a projection of `task_id` in `session_id` reads.
    ///
    /// Snapshot-consistent by construction: the ledger head is read first and
    /// nothing past it is projected, so an event committed while the export runs
    /// is outside the bundle rather than half in it. Manifests and artifacts are
    /// read by the identities those events name, so they cannot drift past the
    /// cut either.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Store`] if a read fails, and [`EvalError::NotFound`]
    /// if the session does not exist.
    pub fn load(&self, session_id: SessionId, task_id: TaskId) -> Result<SourceRecords, EvalError> {
        let high_water = self.events.head()?.unwrap_or(GlobalSeq::new(0));
        let session = self.session(session_id)?.ok_or(EvalError::NotFound)?;
        let events: Vec<EventEnvelope> = self
            .events
            .read(&EventQuery::for_session(session_id))?
            .into_iter()
            .filter(|e| e.global_seq <= high_water)
            .collect();
        let events = crate::session::as_it_stands(events);

        let reader = self.db.reader()?;
        let mut manifests: BTreeMap<ContextManifestId, ContextManifest> = BTreeMap::new();
        let mut fingerprints = BTreeMap::new();
        let mut referenced: BTreeSet<ArtifactId> = BTreeSet::new();
        for envelope in &events {
            referenced.extend(envelope.artifact_refs.iter().map(|r| r.artifact_id));
            match &envelope.payload {
                DomainEvent::ContextCompiled(compiled) => {
                    if let Some(manifest) =
                        inference_repo::get_manifest(&reader, compiled.context_manifest_id)?
                    {
                        manifests.insert(manifest.id, manifest);
                    }
                }
                DomainEvent::ToolCallRequested(requested) => {
                    // A digest of the arguments' canonical form, inline or
                    // externalized alike, so one call written two ways
                    // fingerprints once (projection 2). Externalized arguments are read
                    // to be put in it, once their bytes are verified against their digest
                    // as every referenced artifact's are below: arguments whose record is
                    // gone, whose content was purged or whose bytes no longer match have
                    // no fingerprint, never their artifact's digest in place of one,
                    // which a canonical fingerprint of the same call need not equal; any
                    // other failure to read them is the store's, as it is for
                    // `artifact_state`.
                    let fingerprint = match &requested.arguments {
                        ContentRef::Inline { text, .. } => {
                            Some(arguments_fingerprint(text.as_bytes()))
                        }
                        ContentRef::Artifact { artifact_id, .. } => {
                            referenced.insert(*artifact_id);
                            match self
                                .artifacts
                                .verify(*artifact_id)
                                .and_then(|()| self.artifacts.get(*artifact_id))
                            {
                                Ok(bytes) => Some(arguments_fingerprint(&bytes)),
                                Err(
                                    StoreError::NotFound { .. }
                                    | StoreError::ArtifactPurged { .. }
                                    | StoreError::ArtifactCorrupt { .. },
                                ) => None,
                                Err(other) => return Err(other.into()),
                            }
                        }
                    };
                    if let Some(fingerprint) = fingerprint {
                        fingerprints.insert(requested.operation_id, fingerprint);
                    }
                }
                DomainEvent::OperationCompleted(completed) => {
                    if let ContentRef::Artifact { artifact_id, .. } = &completed.observation {
                        referenced.insert(*artifact_id);
                    }
                }
                DomainEvent::UserMessageReceived(m)
                | DomainEvent::TurnMessageReceived(oath_core::event::TurnMessageReceived {
                    message: m,
                    ..
                }) => {
                    if let ContentRef::Artifact { artifact_id, .. } = &m.content {
                        referenced.insert(*artifact_id);
                    }
                }
                DomainEvent::AssistantMessageCompleted(m) => {
                    if let ContentRef::Artifact { artifact_id, .. } = &m.content {
                        referenced.insert(*artifact_id);
                    }
                }
                _ => {}
            }
        }

        let mut artifacts = BTreeMap::new();
        for artifact_id in referenced {
            let (meta, state) = self.artifact_state(artifact_id)?;
            artifacts.insert(
                artifact_id,
                SourceArtifact {
                    digest: meta.as_ref().map(|a| a.digest.to_string()),
                    sensitivity: meta.as_ref().map(|a| a.sensitivity),
                    state,
                },
            );
        }

        let serialized =
            serde_json::to_vec(&events).map_err(|e| EvalError::Encoding(e.to_string()))?;
        Ok(SourceRecords {
            owner: session.principal_id,
            session_id,
            task_id,
            high_water,
            event_digest: content_digest(&serialized).to_string(),
            events,
            manifests,
            artifacts,
            argument_fingerprints: fingerprints,
        })
    }
}

/// A tool call's arguments' fingerprint: the store's content digest of their
/// canonical form ([`oath_core::json::canonical_bytes`]), the one a case's
/// critical context is resolved by too (`super::runner`).
pub(crate) fn arguments_fingerprint(arguments: &[u8]) -> String {
    content_digest(&oath_core::json::canonical_bytes(arguments)).to_string()
}
