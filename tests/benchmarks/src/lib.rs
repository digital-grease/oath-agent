//! Runtime performance benchmarks.
//!
//! Runtime mechanics and agent quality are separate measurements: a task can
//! succeed while startup, fanout or storage latency regresses badly. This
//! crate measures the mechanics, and nothing about whether an agent solved
//! anything.
//!
//! # A runner of its own
//!
//! Rather than a benchmark framework, for three reasons:
//!
//! * it asks for p50, p95 and p99, not a mean ([`measure`]);
//! * every result records its environment: hardware, kernel, filesystem,
//!   Rust and Python versions, build profile, commit, fixture version and
//!   the store's durability mode ([`environment`]);
//! * a regression is reported per dimension against a stored baseline, and
//!   accepting one is a recorded act with a reason ([`compare`]).
//!
//! # The thirteen
//!
//! Initial nine, the tenth added, a restore point's scans of a folder three of long
//! sessions: one loop iteration's host overhead as a session grows
//! ([`benches::iteration`]), the store's writer's longest hold and a concurrent
//! session's commits meanwhile ([`benches::hold`]), timed by the store's
//! `bench-writer-hold` feature, which this crate alone enables, and the share of each
//! call's rendered bytes a provider's cache could keep ([`benches::cache`]). A benchmark
//! named before its runner would be held in [`benches::AWAITING_RUNNER`], now empty.
//! Each runs at a smoke size small enough for CI (`tests/smoke.rs`) and a full size run
//! by hand on controlled hardware ([`benches`]). Results go to an evaluation store,
//! `eval.db`, and to JSON ([`result`]).
//!
//! This crate is a workspace member beside the provider contract suite and
//! never part of the installed binary; it measures the host from outside,
//! through its crates as a host's caller would, and nothing depends on it.
//! Its binary is `oath-bench`.

#![forbid(unsafe_code)]

pub mod benches;
pub mod compare;
pub mod environment;
pub mod measure;
pub mod result;

/// Why a benchmark could not run or be kept. The message names what and
/// why.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct BenchError(pub String);

impl BenchError {
    /// An error saying `what` failed, with its cause.
    pub fn from_cause(what: &str, cause: impl std::fmt::Display) -> Self {
        Self(format!("{what}: {cause}"))
    }
}

/// A benchmark step's result.
pub type BenchResult<T> = Result<T, BenchError>;

pub use oath_core::eval::{Benchmark, BenchmarkSize, BenchmarkUnit};
