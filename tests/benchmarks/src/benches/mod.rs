//! Nine initial benchmarks and the tenth, each at a smoke size and a full one.
//!
//! Each runs over fixtures it builds in a scratch directory of its own, so a
//! run measures the code and never the state of a machine's own data. The
//! sizes are fixtures: a change to one is a new fixture version, so a result
//! is never compared with one measured over another fixture.

use std::path::{Path, PathBuf};

use oath_core::eval::{Benchmark, BenchmarkSize};
use oath_core::time::{Clock, SystemClock};

use crate::BenchResult;
use crate::environment::Environment;
use crate::measure::Dimension;
use crate::result::BenchmarkResult;

mod artifacts;
mod attach;
mod commit;
mod context;
mod daemon;
mod fanout;
mod python;
pub mod restore;
mod retrieval;
mod sandbox;
mod world;

/// The benchmarks named before the code that runs them: three of long sessions,
/// which joined `Benchmark` and run. Each leaves this list with its runner;
/// [`run`] refuses each until then, and a run of every benchmark runs the rest.
pub const AWAITING_RUNNER: &[Benchmark] = &[
    Benchmark::LoopIteration,
    Benchmark::WriterHold,
    Benchmark::PromptCache,
];

/// Every benchmark this build runs: `Benchmark::ALL` but
/// [`AWAITING_RUNNER`].
#[must_use]
pub fn runnable() -> Vec<Benchmark> {
    Benchmark::ALL
        .into_iter()
        .filter(|b| !AWAITING_RUNNER.contains(b))
        .collect()
}

/// What a benchmark is run with.
#[derive(Debug, Clone)]
pub struct Context {
    /// Where its fixtures go; a fresh directory under it per benchmark.
    pub scratch: PathBuf,
    /// Where the managed Python runtime is, or is provisioned to.
    pub python_data: PathBuf,
}

/// What one benchmark measured.
#[derive(Debug, Clone)]
pub struct Measured {
    /// Its dimensions.
    pub dimensions: Vec<Dimension>,
    /// Its fixture's version.
    pub fixture_version: u32,
    /// The Python runtime it ran, if it ran one.
    pub python: Option<String>,
}

impl Measured {
    fn of(fixture_version: u32, dimensions: Vec<Dimension>) -> Self {
        Self {
            dimensions,
            fixture_version,
            python: None,
        }
    }
}

/// Run `benchmark` at `size`.
///
/// # Errors
///
/// Returns [`crate::BenchError`] when it cannot run: a fixture that cannot be
/// built, or a facility the host lacks, such as the sandbox. It never skips
/// silently: a host that cannot run a benchmark cannot report its numbers.
pub fn run(benchmark: Benchmark, size: BenchmarkSize, context: &Context) -> BenchResult<Measured> {
    let scratch = tempfile::Builder::new()
        .prefix("oath-bench-")
        .tempdir_in(&context.scratch)
        .map_err(|e| crate::BenchError::from_cause("a scratch directory", e))?;
    let dir = scratch.path();
    match benchmark {
        Benchmark::EventCommit => commit::run(size, dir),
        Benchmark::EventFanout => fanout::run(size, dir),
        Benchmark::ContextCompilation => context::run(size),
        Benchmark::Retrieval => retrieval::run(size, dir),
        Benchmark::ArtifactPutRead => artifacts::run(size, dir),
        Benchmark::DaemonColdStart => daemon::run(size, dir),
        Benchmark::SessionAttach => attach::run(size, dir),
        Benchmark::PythonHostCall => python::run(size, dir, &context.python_data),
        Benchmark::SandboxExec => sandbox::run(size, dir),
        Benchmark::RestorePoint => restore::run(size, dir),
        Benchmark::LoopIteration | Benchmark::WriterHold | Benchmark::PromptCache => {
            Err(crate::BenchError::from_cause(
                &format!("{benchmark:?}"),
                "it has no runner until a later version",
            ))
        }
    }
}

/// Run `benchmark` at `size` and seal its result.
///
/// # Errors
///
/// As [`run`].
pub fn measure(
    benchmark: Benchmark,
    size: BenchmarkSize,
    context: &Context,
) -> BenchResult<BenchmarkResult> {
    let recorded_at = SystemClock.now();
    let measured = run(benchmark, size, context)?;
    BenchmarkResult::seal(
        benchmark,
        size,
        Environment::read(&context.scratch, measured.fixture_version, measured.python),
        measured.dimensions,
        recorded_at,
    )
}

/// `smoke` at the smoke size and `full` at the full one.
const fn sized<T: Copy>(size: BenchmarkSize, smoke: T, full: T) -> T {
    match size {
        BenchmarkSize::Smoke => smoke,
        BenchmarkSize::Full => full,
    }
}

/// A current-thread async runtime for one benchmark.
fn runtime() -> BenchResult<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|e| crate::BenchError::from_cause("an async runtime", e))
}

/// `path` as a directory, created.
fn directory(path: &Path) -> BenchResult<PathBuf> {
    std::fs::create_dir_all(path)
        .map_err(|e| crate::BenchError::from_cause(&path.display().to_string(), e))?;
    Ok(path.to_path_buf())
}
