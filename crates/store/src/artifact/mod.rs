//! The artifact store and catalog.
//!
//! Large logs, diffs, reports, traces, snapshots and screenshots MUST NOT be
//! stored inline in event payloads. The design gives the flow this module sits
//! in the middle of:
//!
//! ```text
//! raw result → artifact store → bounded observation/digest → model context
//! ```
//!
//! Local storage is content-addressed with **stable public artifact IDs
//! independent from the chosen digest algorithm**. That independence is why
//! [`oath_core::ids::ArtifactId`] and [`oath_core::artifact::ContentDigest`]
//! are separate types: resolving later changes how bytes are addressed without
//! invalidating a single stored reference.

pub(crate) mod catalog;
pub(crate) mod local_cas;

pub use catalog::{ArtifactCatalog, GcCandidate, SqliteArtifactCatalog};
pub use local_cas::{
    ArtifactStore, DEDUP_SENSITIVITY_CEILING, LocalCasArtifactStore, PutRequest, SearchHit,
    content_digest,
};

/// Whether any event of `session_id` references `artifact_id`: the artifacts a
/// session may read through `artifact.read` and `artifact.search`.
///
/// # Errors
///
/// Returns [`crate::StoreError::Sqlite`] if the ledger cannot be read.
pub fn referenced_in_session(
    connection: &rusqlite::Connection,
    artifact_id: oath_core::ids::ArtifactId,
    session_id: oath_core::ids::SessionId,
) -> crate::StoreResult<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM event_artifact_refs r JOIN events e ON e.global_seq = r.event_global_seq
             WHERE r.artifact_id = ?1 AND e.session_id = ?2
         )",
        rusqlite::params![artifact_id.to_string(), session_id.to_string()],
        |row| row.get(0),
    )?)
}
