//! A fast smoke of every benchmark, for CI.
//!
//! Each nine runs at its smoke size, measures every dimension it names, and its
//! result is kept and read back, its environment recorded. The numbers are not
//! compared: CI's machines are not controlled hardware, and a smoke size says
//! that a benchmark runs and roughly how fast, not whether it regressed. A host
//! that cannot run one fails rather than skips, as the sandbox's and Python's
//! own tests do.

use std::path::PathBuf;

use oath_benchmarks::benches::{Context, measure};
use oath_benchmarks::compare::{Change, compare};
use oath_benchmarks::result::ResultStore;
use oath_benchmarks::{Benchmark, BenchmarkSize};
use oath_core::eval::{BuildProfile, Durability};

#[test]
fn every_benchmark_runs_at_its_smoke_size_and_its_result_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let scratch = dir.path().join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    let context = Context {
        scratch,
        python_data: PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python"),
    };
    let store = ResultStore::open(&dir.path().join("results")).unwrap();
    for benchmark in Benchmark::ALL {
        let result = measure(benchmark, BenchmarkSize::Smoke, &context)
            .unwrap_or_else(|e| panic!("{benchmark:?} did not run: {e}"));
        assert!(!result.dimensions.is_empty(), "{benchmark:?}");
        for d in &result.dimensions {
            assert!(d.samples > 0 && d.p50 <= d.p95 && d.p95 <= d.p99, "{d:?}");
            assert!(d.min <= d.p50 && d.p99 <= d.max, "{d:?}");
        }
        let environment = &result.environment;
        assert_eq!(
            environment.durability,
            Durability::Full,
            "a later version's default"
        );
        assert_eq!(environment.build_profile, BuildProfile::Debug);
        assert!(
            environment.rust.starts_with("rustc "),
            "{}",
            environment.rust
        );
        assert_eq!(
            environment.python.is_some(),
            benchmark == Benchmark::PythonHostCall,
            "{benchmark:?}"
        );
        store.save(&result).unwrap();
        let kept = store.load(&result.id).unwrap();
        assert_eq!(kept, result);
        let same = compare(&kept, &result, &[]);
        assert!(same.dimensions.iter().all(|d| d.change == Change::Same));
    }
    let listed = store.index().benchmarks(None, None, None, None).unwrap();
    assert_eq!(listed.len(), Benchmark::ALL.len());
}

// A result is compared only with one from its environment, and a file that does
// not match its identity is refused.
#[test]
fn a_baseline_is_the_latest_result_from_the_same_environment() {
    let dir = tempfile::tempdir().unwrap();
    let scratch = dir.path().join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    let context = Context {
        scratch,
        python_data: PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python"),
    };
    let store = ResultStore::open(&dir.path().join("results")).unwrap();
    let first = measure(Benchmark::EventCommit, BenchmarkSize::Smoke, &context).unwrap();
    assert!(store.baseline_for(&first).unwrap().is_none());
    store.save(&first).unwrap();
    let second = measure(Benchmark::EventCommit, BenchmarkSize::Smoke, &context).unwrap();
    assert_eq!(store.baseline_for(&second).unwrap().unwrap().id, first.id);

    let path = dir
        .path()
        .join("results/benchmarks")
        .join(format!("{}.json", first.id.replace(':', "-")));
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    tampered["dimensions"][0]["p50"] = serde_json::json!(1);
    std::fs::write(&path, tampered.to_string()).unwrap();
    assert!(store.load(&first.id).is_err());
}
