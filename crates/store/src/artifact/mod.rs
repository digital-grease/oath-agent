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

/// Whether any event in `session_id`'s history references `artifact_id`: the
/// artifacts a session may read through `artifact.read` and `artifact.search`,
/// and those a handle in its kernel's save may name. Its history is its
/// lineage: a fork's includes what its ancestors' events referenced up to its
/// cut, and nothing.
///
/// # Errors
///
/// Returns [`crate::StoreError::Sqlite`] if the ledger cannot be read, and
/// [`crate::StoreError::CorruptRow`] for a lineage that returns to itself.
pub fn referenced_in_session(
    connection: &rusqlite::Connection,
    artifact_id: oath_core::ids::ArtifactId,
    session_id: oath_core::ids::SessionId,
) -> crate::StoreResult<bool> {
    for segment in crate::lineage::Lineage::resolve(connection, session_id)?.segments() {
        let through = segment
            .through
            .map(|seq| crate::repository::u64_to_sql("events", "global_seq", seq.get()))
            .transpose()?;
        let found: bool = connection.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM event_artifact_refs r JOIN events e ON e.global_seq = r.event_global_seq
                 WHERE r.artifact_id = ?1 AND e.session_id = ?2
                   AND (?3 IS NULL OR e.global_seq <= ?3)
             )",
            rusqlite::params![
                artifact_id.to_string(),
                segment.session_id.to_string(),
                through
            ],
            |row| row.get(0),
        )?;
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}
