//! Trace bundles: versioned, access-controlled projections of canonical records.
//!
//! [`project()`] turns records a loader has read into a [`TraceBundle`] for one
//! caller's access, and [`TraceBundle::view`] re-applies access when a stored
//! bundle is read again. Neither stores anything, and neither can: the loader,
//! the export directory and the content reader live with the host code that owns
//! the store (`oath_runtime::eval`).

pub mod access;
pub mod bundle;
pub mod project;

pub use access::{HeldOutAuthority, SessionScope, TraceAccess};
pub use bundle::{
    ArtifactState, AuthorityDecisionTrace, AuthorizationTrace, Completeness, ContentHandle,
    ContentLocator, Evidence, Gap, Metric, RedactionCategory, ToolOutcomeTrace, TraceBundle,
    TraceBundleId, Unavailability,
};
pub use project::{NotDiscoverable, SourceArtifact, SourceRecords, project};
