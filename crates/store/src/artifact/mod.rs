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
//!
//! What references an artifact is one walk, [`references`], which the
//! catalog's refusal to forget a referenced record, a session's deletion
//! and [`collection`], the collection at a host's start of what nothing
//! references, all judge.

pub(crate) mod catalog;
pub mod collection;
pub(crate) mod local_cas;
pub(crate) mod walk;

pub use catalog::{ArtifactCatalog, GcCandidate, SqliteArtifactCatalog};
pub use local_cas::{
    ArtifactStore, DEDUP_SENSITIVITY_CEILING, LocalCasArtifactStore, PutRequest, SearchHit,
    content_digest, digest_of,
};
pub use walk::{
    KEYED, LISTED, MENTIONS, NAMES_NO_ARTIFACT, Place, UNKEYED, is_referenced, places, references,
};

/// Whether any event in `session_id`'s history references `artifact_id`: the
/// artifacts a session may read through `artifact.read` and `artifact.search`,
/// and those a handle in its kernel's save may name. Its history is its
/// lineage: a fork's includes what its ancestors' events referenced up to its
/// cut, and nothing. What an event keeps for its person alone is none of them.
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
                   AND r.role <> 'FOR_ITS_PERSON'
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

/// Whether an event of `task_id`'s references `artifact_id`: one its own work
/// made, or was shown.
///
/// # Errors
///
/// Returns [`crate::StoreError::Sqlite`] if the ledger cannot be read.
pub fn referenced_in_task(
    connection: &rusqlite::Connection,
    artifact_id: oath_core::ids::ArtifactId,
    task_id: oath_core::ids::TaskId,
) -> crate::StoreResult<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM event_artifact_refs r JOIN events e ON e.global_seq = r.event_global_seq
             WHERE r.artifact_id = ?1 AND e.task_id = ?2
               AND r.role <> 'FOR_ITS_PERSON'
         )",
        rusqlite::params![artifact_id.to_string(), task_id.to_string()],
        |row| row.get(0),
    )?)
}

/// Whether a client attached to `session_id` may read `artifact_id` by its
/// identity alone, through `artifact.get`: an artifact
/// [`referenced_in_session`] finds, through the session's lineage to each
/// ancestor's cut; or one a change set made by an agent of the session names,
/// its diff, a file's content or its test output, which `changeset.inspect`
/// gives a client to fetch and no event names whole.
///
/// A change set is the session's as `changeset.inspect` judges it: its
/// source view's owner is an agent of this session, a child's included. A
/// fork's own change sets are its own; its parent's reach it only as its
/// parent's events up to the cut name them.
///
/// It says nothing of a working-memory note, which no client reads: the caller
/// refuses one first.
///
/// # Errors
///
/// As [`referenced_in_session`].
pub fn named_in_session(
    connection: &rusqlite::Connection,
    artifact_id: oath_core::ids::ArtifactId,
    session_id: oath_core::ids::SessionId,
) -> crate::StoreResult<bool> {
    if referenced_in_session(connection, artifact_id, session_id)? {
        return Ok(true);
    }
    Ok(connection.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_changesets c
             JOIN workspaces w ON w.id = c.source_workspace_id
             JOIN agents a ON a.id = w.owner_agent_id
             WHERE a.session_id = ?2
               AND (c.diff_artifact_id = ?1
                    OR EXISTS (SELECT 1 FROM workspace_file_changes f
                               WHERE f.changeset_id = c.id AND f.content_artifact_id = ?1)
                    OR EXISTS (SELECT 1 FROM workspace_changeset_tests t
                               WHERE t.changeset_id = c.id AND t.artifact_id = ?1))
         )",
        rusqlite::params![artifact_id.to_string(), session_id.to_string()],
        |row| row.get(0),
    )?)
}
