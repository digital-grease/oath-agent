//! `oath-bench`: run the runtime benchmarks, keep their results, and compare
//! each with its baseline, dimension by dimension.
//!
//! ```text
//! oath-bench run [--full] [--only NAME]... [--dir DIR]
//! oath-bench list [--dir DIR]
//! oath-bench compare BASELINE CURRENT [--dir DIR]
//! oath-bench accept RESULT DIMENSION --reason TEXT [--dir DIR]
//! ```
//!
//! Results are kept in `target/benchmarks` by default: an evaluation store
//! and a JSON file per result. A run compares each result with the latest
//! one of the same benchmark and size from the same environment, and exits
//! with 1 when a dimension regressed and no one accepted it, so a run on
//! controlled hardware can gate a change. A smoke run, which CI makes, keeps
//! nothing to compare: `tests/smoke.rs` checks only that each runs.

// A command-line tool's output is its interface.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use oath_benchmarks::benches::{self, Context};
use oath_benchmarks::compare::{Change, Comparison, compare};
use oath_benchmarks::result::ResultStore;
use oath_benchmarks::{BenchError, Benchmark, BenchmarkSize};
use oath_core::eval::BenchmarkAcceptanceEntry;
use oath_core::time::{Clock, SystemClock};

// The `oath` binary's own, shared by path: what it does takes `unsafe` code,
// which every library crate of the workspace forbids.
#[path = "../../../apps/cli/src/descriptors.rs"]
mod descriptors;

#[derive(Debug, Parser)]
#[command(name = "oath-bench", about = "Runtime performance benchmarks.")]
struct Cli {
    /// Where results are kept.
    #[arg(long, global = true)]
    dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run benchmarks, keep each result, and compare it with its baseline.
    Run {
        /// The full sizes, for controlled hardware; the smoke sizes otherwise.
        #[arg(long)]
        full: bool,
        /// Only this benchmark; repeat for several.
        #[arg(long = "only", value_enum)]
        only: Vec<Name>,
        /// Where the managed Python runtime is, or is provisioned to.
        #[arg(long)]
        python: Option<PathBuf>,
    },
    /// The results kept, newest first.
    List,
    /// Compare two kept results.
    Compare {
        /// The baseline.
        baseline: String,
        /// The result.
        current: String,
    },
    /// Accept a result's regression in one dimension, for a reason kept
    /// beside it.
    Accept {
        /// The result.
        result: String,
        /// The dimension.
        dimension: String,
        /// Why the regression is worth it.
        #[arg(long)]
        reason: String,
    },
}

/// A benchmark, as a flag names it.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Name {
    EventCommit,
    EventFanout,
    ContextCompilation,
    Retrieval,
    ArtifactPutRead,
    DaemonColdStart,
    SessionAttach,
    PythonHostCall,
    SandboxExec,
    RestorePoint,
    LoopIteration,
    WriterHold,
    PromptCache,
}

impl Name {
    const fn benchmark(self) -> Benchmark {
        match self {
            Self::EventCommit => Benchmark::EventCommit,
            Self::EventFanout => Benchmark::EventFanout,
            Self::ContextCompilation => Benchmark::ContextCompilation,
            Self::Retrieval => Benchmark::Retrieval,
            Self::ArtifactPutRead => Benchmark::ArtifactPutRead,
            Self::DaemonColdStart => Benchmark::DaemonColdStart,
            Self::SessionAttach => Benchmark::SessionAttach,
            Self::PythonHostCall => Benchmark::PythonHostCall,
            Self::SandboxExec => Benchmark::SandboxExec,
            Self::RestorePoint => Benchmark::RestorePoint,
            Self::LoopIteration => Benchmark::LoopIteration,
            Self::WriterHold => Benchmark::WriterHold,
            Self::PromptCache => Benchmark::PromptCache,
        }
    }
}

fn target() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target")
}

fn main() -> ExitCode {
    // First, while there is one thread, as `oath` does: a benchmark starts
    // real sandboxes, and nothing this process inherited open may reach one.
    descriptors::close_inherited_on_exec();
    descriptors::hold_as_many_as_allowed();
    let cli = Cli::parse();
    match execute(&cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("oath-bench: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: &Cli) -> Result<ExitCode, BenchError> {
    let dir = cli
        .dir
        .clone()
        .unwrap_or_else(|| target().join("benchmarks"));
    let store = ResultStore::open(&dir)?;
    match &cli.command {
        Command::Run { full, only, python } => {
            let size = if *full {
                BenchmarkSize::Full
            } else {
                BenchmarkSize::Smoke
            };
            let chosen: Vec<Benchmark> = if only.is_empty() {
                oath_benchmarks::benches::runnable()
            } else {
                only.iter().map(|n| n.benchmark()).collect()
            };
            let scratch = dir.join("scratch");
            std::fs::create_dir_all(&scratch)
                .map_err(|e| BenchError::from_cause(&scratch.display().to_string(), e))?;
            let context = Context {
                scratch,
                python_data: python
                    .clone()
                    .unwrap_or_else(|| target().join("tmp").join("oath-python")),
            };
            let mut regressed = false;
            for benchmark in chosen {
                let result = benches::measure(benchmark, size, &context)?;
                let baseline = store.baseline_for(&result)?;
                store.save(&result)?;
                println!("{}  {:?} {:?}", result.id, result.benchmark, result.size);
                for d in &result.dimensions {
                    println!(
                        "  {}: p50 {} p95 {} p99 {} ({} samples, {:?})",
                        d.name, d.p50, d.p95, d.p99, d.samples, d.unit
                    );
                }
                if let Some(baseline) = baseline {
                    let comparison = compare(&baseline, &result, &[]);
                    print_comparison(&comparison);
                    regressed |= !comparison.unaccepted_regressions().is_empty();
                }
            }
            Ok(if regressed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::List => {
            let entries = store
                .index()
                .benchmarks(None, None, None, None)
                .map_err(|e| BenchError::from_cause("reading results", e))?;
            for entry in entries {
                println!(
                    "{}  {:?} {:?}  {}  {:?}  {}",
                    entry.result_id,
                    entry.benchmark,
                    entry.size,
                    entry.commit_id,
                    entry.build_profile,
                    entry.recorded_at.to_rfc3339()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Compare { baseline, current } => {
            let (b, c) = (store.load(baseline)?, store.load(current)?);
            if b.environment.comparable() != c.environment.comparable() {
                println!("not comparable: the two ran in different environments");
                return Ok(ExitCode::FAILURE);
            }
            let comparison = compare(&b, &c, &store.acceptances(current)?);
            print_comparison(&comparison);
            Ok(if comparison.unaccepted_regressions().is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Command::Accept {
            result,
            dimension,
            reason,
        } => {
            store.load(result)?;
            store
                .index()
                .accept_regression(&BenchmarkAcceptanceEntry {
                    result_id: result.clone(),
                    dimension: dimension.clone(),
                    reason: reason.clone(),
                    accepted_by: oath_core::principal::LOCAL_USER,
                    accepted_at: SystemClock.now(),
                })
                .map_err(|e| BenchError::from_cause("recording the acceptance", e))?;
            println!("accepted {dimension} of {result}: {reason}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_comparison(comparison: &Comparison) {
    println!("  against {}", comparison.baseline);
    for d in &comparison.dimensions {
        let percent = d
            .percent
            .map_or_else(|| "n/a".to_owned(), |p| format!("{p:+}%"));
        let accepted = d
            .accepted
            .as_deref()
            .map_or_else(String::new, |r| format!(", accepted: {r}"));
        let word = match d.change {
            Change::Better => "better",
            Change::Same => "same",
            Change::Worse => "WORSE",
            Change::Unmatched => "unmatched",
        };
        println!("    {}: {word} {percent}{accepted}", d.dimension);
    }
}
