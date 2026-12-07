//! The host half of evaluation: experiments loop.
//!
//! The pure half (the bundle, the projection, the evaluation records and the
//! comparator) is `oath_telemetry`, which cannot reach the store. This module
//! is what can: it reads canonical records ([`source`]), keeps export files,
//! indexes them in the evaluation store and enforces access when they are read
//! ([`export`]), reads the case corpus ([`corpus`]), runs a case against the
//! scripted model ([`runner`]), asks a judge ([`judge`]), runs a controlled
//! experiment of paired trials ([`experiment`]), sealed or live against a
//! person's deployments within a ceiling ([`cost`]), and weighs a live run's
//! routing choice.
//!
//! # Why it lives here
//!
//! The design says eval runners "may later split if large", leaves crate
//! boundaries to be decided from what implementation shows. A new crate would
//! be that decision taken silently, so the runner sits in the one crate that
//! already composes the store, the runtime and telemetry.
//!
//! # What it deliberately does not do
//!
//! * Append to the ledger it reads. An export reads through
//!   [`source::ReadOnlyStore`], which has no write path. The only writes a lab
//!   makes are its runs, through the ordinary runtime, into the lab's own
//!   store, and its records, into the evaluation store.
//! * Read a person's configuration beyond their deployments, their
//!   credential bindings and their routing policy. A live lab is given no
//!   skill, integration or plugin of theirs. Held-out cases are kept and run
//!   behind the evaluator boundary.

pub mod corpus;
pub mod cost;
mod evidence;
pub mod experiment;
pub mod export;
pub mod judge;
pub mod mining;
pub mod promote;
pub mod proposer;
pub mod runner;
pub mod source;

pub use corpus::{CorpusCase, load_corpora, load_corpus};
pub use experiment::{ExperimentPlan, Experiments};
pub use export::{ContentError, ExportDirectory, ExportPurpose, OpenedComparison, Placement};
pub use judge::{Judge, LiveJudge, ScriptedJudge};
pub use oath_core::eval::{HeldOutAction, HeldOutAuditEntry, HeldOutOutcome};
pub use promote::{PromotionTargets, promote};
pub use runner::{Identifiers, Lab, LiveModels, ProcessIsolation, judge_toolchain, programs_held};
pub use source::ReadOnlyStore;

/// Why an evaluation step could not be completed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EvalError {
    /// A store read failed.
    #[error(transparent)]
    Store(#[from] oath_store::StoreError),

    /// The runtime could not run the case.
    #[error(transparent)]
    Runtime(#[from] crate::RuntimeError),

    /// An export file could not be read or written.
    #[error("export io at {path}: {source}")]
    Io {
        /// Which path.
        path: String,
        /// The underlying failure.
        source: std::io::Error,
    },

    /// An export record could not be encoded or decoded.
    #[error("an export record could not be encoded or decoded: {0}")]
    Encoding(String),

    /// No such export, or not one this caller may discover.
    ///
    /// One variant for both, with no detail: an undiscoverable record must
    /// look exactly like a missing one.
    #[error("no such export")]
    NotFound,

    /// A stored file does not match its identity or its body digest.
    #[error("the stored {what} does not match its identity")]
    Integrity {
        /// Which kind of record.
        what: String,
    },

    /// An export directory was opened for a purpose other than the one it was
    /// created for, so it would be kept under the wrong retention class.
    #[error("the export directory was created as {recorded}")]
    PurposeMismatch {
        /// The purpose it was created for.
        recorded: String,
    },

    /// The case cannot be run faithfully by this runner.
    #[error("the case cannot be run: {0}")]
    Case(String),
}
