//! A fast smoke of every benchmark, for CI.
//!
//! Each of the thirteen, ten three of long sessions, runs at its smoke size,
//! measures every dimension it names, and its result is kept and read back, its
//! environment recorded. The numbers are not compared: CI's machines are not
//! controlled hardware, and a smoke size says that a benchmark runs and roughly
//! how fast, not whether it regressed. A host that cannot run one fails rather
//! than skips, as the sandbox's and Python's own tests do.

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
    for benchmark in oath_benchmarks::benches::runnable() {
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
    assert_eq!(
        listed.len(),
        Benchmark::ALL.len() - oath_benchmarks::benches::AWAITING_RUNNER.len()
    );
}

// A benchmark named before its runner is refused, never measured as nothing,
// and is the only kind left out of a run of every benchmark.
#[test]
fn a_benchmark_awaiting_its_runner_is_refused_and_only_it_is_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let context = Context {
        scratch: dir.path().to_path_buf(),
        python_data: PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python"),
    };
    for benchmark in oath_benchmarks::benches::AWAITING_RUNNER {
        let refused = measure(*benchmark, BenchmarkSize::Smoke, &context).unwrap_err();
        assert!(refused.to_string().contains("no runner"), "{refused}");
    }
    let runnable = oath_benchmarks::benches::runnable();
    assert_eq!(
        runnable.len() + oath_benchmarks::benches::AWAITING_RUNNER.len(),
        Benchmark::ALL.len()
    );
    assert!(
        runnable
            .iter()
            .all(|b| !oath_benchmarks::benches::AWAITING_RUNNER.contains(b))
    );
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

/// A context for one benchmark run in `dir`.
fn context_in(dir: &std::path::Path) -> Context {
    let scratch = dir.join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    Context {
        scratch,
        python_data: PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python"),
    }
}

// A long session is seeded to exactly the count it names, counted back from its
// ledger, and a count it cannot be seeded to is refused, never measured as
// another.
#[test]
fn a_long_session_is_seeded_to_exactly_its_count_or_refused() {
    use oath_benchmarks::benches::long::LongSession;
    let dir = tempfile::tempdir().unwrap();
    let host = LongSession::new(&dir.path().join("host"), 2).unwrap();
    let opening = host.count().unwrap();
    assert!(opening > host.template().len(), "{opening}");
    let refused = host.seed_to(opening - 1).unwrap_err();
    assert!(
        refused.to_string().contains("cannot be seeded"),
        "{refused}"
    );
    assert_eq!(host.count().unwrap(), opening, "a refusal seeds nothing");
    // Past a batch and within a template, so neither boundary is the
    // count's.
    let target = oath_benchmarks::benches::long::SEED_BATCH + host.template().len() / 2 + 7;
    host.seed_to(target).unwrap();
    assert_eq!(host.count().unwrap(), target);
    // A seeded session is still one a turn runs in, its model's time apart.
    let turn = host.turn().unwrap();
    assert_eq!(turn.calls, 1);
    assert!(turn.model > std::time::Duration::ZERO, "{turn:?}");
    assert_eq!(turn.host() + turn.model, turn.wall);
}

// A piece of work's longest hold is the writer's while it ran, never a hold
// made before it began.
#[test]
fn a_works_longest_hold_counts_nothing_held_before_it() {
    use oath_benchmarks::benches::hold::hold_during;
    use oath_benchmarks::benches::long::LongSession;
    let dir = tempfile::tempdir().unwrap();
    let host = LongSession::new(&dir.path().join("host"), 1).unwrap();
    // A seeding's batches, each a long hold.
    let started = std::time::Instant::now();
    host.seed_to(3 * oath_benchmarks::benches::long::SEED_BATCH)
        .unwrap();
    let seeding = started.elapsed() / 3;
    let event = host.template()[0].clone();
    let ((), longest, holds) = hold_during(&host.db, || {
        host.writer
            .commit(
                oath_benchmarks::benches::long::copy_into(
                    &event,
                    host.session_id,
                    oath_core::ids::TurnId::generate(),
                ),
                Vec::new(),
            )
            .unwrap();
    });
    assert_eq!(holds, 1);
    assert!(longest > std::time::Duration::ZERO);
    assert!(longest < seeding, "{longest:?} of a batch's {seeding:?}");
}

// Each long-session benchmark measures what it names at each of its sizes: a
// loop iteration's overhead, the writer's longest hold over each piece of work
// and the concurrent session's commits meanwhile, and each wire's rendered and
// unshared bytes.
#[test]
fn each_long_session_benchmark_measures_what_it_names_at_its_sizes() {
    use oath_benchmarks::benches::{cache, hold, iteration};
    let dir = tempfile::tempdir().unwrap();
    let context = context_in(dir.path());
    let names = |result: &oath_benchmarks::result::BenchmarkResult| {
        result
            .dimensions
            .iter()
            .map(|d| d.name.clone())
            .collect::<Vec<_>>()
    };
    let looped = measure(Benchmark::LoopIteration, BenchmarkSize::Smoke, &context).unwrap();
    assert_eq!(
        names(&looped),
        vec![
            iteration::dimension(1_000),
            iteration::read_dimension(1_000)
        ]
    );
    assert!(looped.dimensions[0].samples >= 3, "{looped:?}");

    let held = measure(Benchmark::WriterHold, BenchmarkSize::Smoke, &context).unwrap();
    assert_eq!(names(&held), hold::dimensions(1_000));
    for d in &held.dimensions {
        assert!(d.min > 0, "{d:?}");
    }

    let cached = measure(Benchmark::PromptCache, BenchmarkSize::Smoke, &context).unwrap();
    // A dimension's name is unique within its benchmark (`measure.rs`).
    for result in [&looped, &held, &cached] {
        let mut unique = names(result);
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), result.dimensions.len(), "{:?}", names(result));
    }
    let expected: Vec<String> = cache::Wire::ALL
        .into_iter()
        .flat_map(|wire| {
            [
                cache::rendered_dimension(wire),
                cache::unshared_dimension(wire),
            ]
        })
        .collect();
    assert_eq!(names(&cached), expected);
    for wire in cache::Wire::ALL {
        let rendered = cached.dimension(&cache::rendered_dimension(wire)).unwrap();
        let fresh = cached.dimension(&cache::unshared_dimension(wire)).unwrap();
        assert_eq!(rendered.unit, oath_core::eval::BenchmarkUnit::Bytes);
        // Two calls of a turn and the next turn's first share at least the
        // tools, the system content and the folder's file.
        assert!(
            fresh.max < rendered.min,
            "{wire:?}: {fresh:?} of {rendered:?}"
        );
    }
}

// What a call shares with the call before is the run of bytes they agree on
// from the start, read in the order a provider's cache reads a request, the
// tools, the system content, the conversation.
#[test]
fn a_calls_shared_bytes_are_its_prefix_in_the_caches_order() {
    use oath_benchmarks::benches::cache::{Wire, shared_prefix, unshared};
    assert_eq!(shared_prefix(b"abcdef", b"abcxyz"), 3);
    assert_eq!(shared_prefix(b"abc", b"abcdef"), 3);
    assert_eq!(shared_prefix(b"", b"abc"), 0);
    // Bytes that agree past the first that differs are not shared.
    assert_eq!(shared_prefix(b"abXdef", b"abYdef"), 2);
    let body = br#"{"model":"m","messages":[1],"system":"s","tools":[2]}"#;
    assert_eq!(
        Wire::Messages.rendered(body).unwrap(),
        br#"[2]"s"[1]"#.to_vec()
    );
    let body = br#"{"input":[1],"instructions":"i"}"#;
    assert_eq!(
        Wire::Responses.rendered(body).unwrap(),
        br#""i"[1]"#.to_vec()
    );
    assert!(Wire::ChatCompletions.rendered(br#"{"tools":[]}"#).is_err());
    assert!(Wire::ChatCompletions.rendered(b"not json").is_err());
    let (sizes, fresh) =
        unshared(&[b"abcd".to_vec(), b"abxy".to_vec(), b"abxyz".to_vec()]).unwrap();
    assert_eq!((sizes, fresh), (vec![4, 5], vec![2, 1]));
    assert!(unshared(&[b"a".to_vec()]).is_err());
}
