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

mod catalog;
mod local_cas;

pub use catalog::{ArtifactCatalog, GcCandidate, SqliteArtifactCatalog};
pub use local_cas::{
    ArtifactStore, DEDUP_SENSITIVITY_CEILING, LocalCasArtifactStore, PutRequest, SearchHit,
    content_digest,
};
