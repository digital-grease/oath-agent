//! The evaluation store: another database beside `state.db`, indexing cases,
//! runs and comparisons by their metadata form, with held-out rows invisible to
//! a caller its authority does not cover and an audit nothing can change.

use std::collections::BTreeSet;
use std::time::Duration;

use oath_core::Timestamp;
use oath_core::eval::{
    Benchmark, BenchmarkAcceptanceEntry, BenchmarkDimensionEntry, BenchmarkResultEntry,
    BenchmarkSize, BenchmarkUnit, BuildProfile, CaseOrigin, CaseSet, Comparability, Durability,
    EvalCaseEntry, EvalRunEntry, ExperimentEntry, ExperimentPhaseEntry, ExperimentTrialEntry,
    HeldOutAction, HeldOutAuditEntry, HeldOutOutcome, PromotionVerdict, RoutingRegretEntry,
    RoutingRegretRunEntry, RubricScore, RunComparisonEntry, RunModeKind, TrialArm, VariantSurface,
    Verdict,
};
use oath_core::ids::PrincipalId;
use oath_core::session::LoopOutcome;
use oath_store::eval::{CoveredCase, EvalStore, Recorded, RunQuery};
use oath_store::{Database, DatabaseConfig, StoreError};

fn at(seconds: u64) -> Timestamp {
    Timestamp::UNIX_EPOCH.saturating_add(Duration::from_secs(seconds))
}

fn digest(byte: u8) -> String {
    format!("blake3:{}", format!("{byte:02x}").repeat(32))
}

fn case(id: &str, version: u32, set: CaseSet) -> EvalCaseEntry {
    EvalCaseEntry {
        case_id: id.to_owned(),
        version,
        set,
        category: "context".to_owned(),
        origin: CaseOrigin::Corpus,
        content_digest: digest(1),
        recorded_at: at(1),
    }
}

fn run(id: &str, case: &EvalCaseEntry, started: u64, verdict: Verdict) -> EvalRunEntry {
    EvalRunEntry {
        run_id: format!("eval-run_{id}"),
        case_id: case.case_id.clone(),
        case_version: case.version,
        case_set: case.set,
        variant: "baseline".to_owned(),
        model_family: "scripted".to_owned(),
        run_mode: RunModeKind::SealedReplay,
        turn_outcome: Some(LoopOutcome::TurnComplete),
        verdict,
        hard_gates_passed: true,
        trace_bundle_id: format!("trace-bundle_{id}"),
        lab: "labs/one".to_owned(),
        started_at: at(started),
        ended_at: at(started + 1),
        recorded_at: at(started + 2),
    }
}

fn nothing() -> BTreeSet<CoveredCase> {
    BTreeSet::new()
}

fn covering(id: &str, version: u32) -> BTreeSet<CoveredCase> {
    BTreeSet::from([(id.to_owned(), version)])
}

fn store() -> (tempfile::TempDir, EvalStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = EvalStore::open(dir.path()).unwrap();
    (dir, store)
}

// The evaluation store is not the operational store, and neither can be opened
// as the other.
#[test]
fn the_evaluation_store_and_the_operational_store_refuse_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let eval = EvalStore::open(dir.path()).unwrap();
    let eval_path = eval.path().to_path_buf();
    drop(eval);
    assert!(matches!(
        Database::open(DatabaseConfig::new(&eval_path)),
        Err(StoreError::Migration { .. })
    ));

    let state = dir.path().join("state.db");
    drop(Database::open(DatabaseConfig::new(&state)).unwrap());
    assert!(matches!(
        Database::open(DatabaseConfig::evaluation(&state)),
        Err(StoreError::Migration { .. })
    ));
}

// A case is immutable by its id and version.
#[test]
fn a_case_is_immutable_by_its_id_and_version() {
    let (_dir, store) = store();
    let first = case("recall", 1, CaseSet::Search);
    assert_eq!(store.record_case(&first).unwrap(), Recorded::New);
    assert_eq!(store.record_case(&first).unwrap(), Recorded::Already);

    let changed = EvalCaseEntry {
        content_digest: digest(2),
        ..first.clone()
    };
    assert!(matches!(
        store.record_case(&changed),
        Err(StoreError::AlreadyExists { .. })
    ));
    let next = EvalCaseEntry {
        version: 2,
        ..changed
    };
    assert_eq!(store.record_case(&next).unwrap(), Recorded::New);
    assert_eq!(
        store
            .case("recall", 1, &nothing())
            .unwrap()
            .unwrap()
            .content_digest,
        digest(1)
    );
}

// Without held-out authority a held-out record is indistinguishable from one
// that does not exist, in every search the index answers.
#[test]
fn a_held_out_case_and_its_runs_are_invisible_to_a_caller_not_covering_them() {
    let (_dir, store) = store();
    let search = case("search", 1, CaseSet::Search);
    let sealed = case("sealed", 1, CaseSet::HeldOut);
    let other = case("other-sealed", 1, CaseSet::HeldOut);
    for c in [&search, &sealed, &other] {
        store.record_case(c).unwrap();
    }
    let open = run("a", &search, 10, Verdict::Pass);
    let held = run("b", &sealed, 20, Verdict::Fail);
    let elsewhere = run("c", &other, 30, Verdict::Pass);
    for r in [&open, &held, &elsewhere] {
        store.record_run(r).unwrap();
    }
    store
        .record_comparison(&RunComparisonEntry {
            comparison_id: "run-comparison_x".to_owned(),
            baseline_run_id: open.run_id.clone(),
            candidate_run_id: held.run_id.clone(),
            comparability: Comparability::NotComparable,
            promotion: PromotionVerdict::NotComparable,
            recorded_at: at(40),
        })
        .unwrap();

    // Nothing covered: only search material.
    assert!(store.case("sealed", 1, &nothing()).unwrap().is_none());
    assert_eq!(
        store
            .cases(&nothing())
            .unwrap()
            .iter()
            .map(|c| c.case_id.as_str())
            .collect::<Vec<_>>(),
        ["search"]
    );
    let ids = |runs: Vec<EvalRunEntry>| runs.into_iter().map(|r| r.run_id).collect::<Vec<_>>();
    assert_eq!(
        ids(store.runs(&RunQuery::default(), &nothing()).unwrap()),
        ["eval-run_a"]
    );
    assert!(store.run(&held.run_id, &nothing()).unwrap().is_none());
    assert!(
        store
            .comparisons_of(&open.run_id, &nothing())
            .unwrap()
            .is_empty(),
        "a comparison with a held-out side is held-out material too"
    );

    // Covering one held-out case reaches that case and nothing else held out.
    let covered = covering("sealed", 1);
    assert!(store.case("sealed", 1, &covered).unwrap().is_some());
    assert!(store.case("other-sealed", 1, &covered).unwrap().is_none());
    assert_eq!(
        ids(store.runs(&RunQuery::default(), &covered).unwrap()),
        ["eval-run_b", "eval-run_a"]
    );
    assert_eq!(
        store.comparisons_of(&open.run_id, &covered).unwrap().len(),
        1
    );

    // A held-out case's own name, asked for directly, is refused the same way.
    assert!(
        store
            .runs(
                &RunQuery {
                    case_id: Some("other-sealed".to_owned()),
                    ..RunQuery::default()
                },
                &covered
            )
            .unwrap()
            .is_empty()
    );
}

// A run's identity is derived from its metadata form, so the same identity is
// the same run; and a run is of a case the store knows.
#[test]
fn a_run_is_recorded_once_and_only_for_a_recorded_case() {
    let (_dir, store) = store();
    let known = case("known", 1, CaseSet::Search);
    store.record_case(&known).unwrap();
    let first = run("a", &known, 10, Verdict::Pass);
    assert_eq!(store.record_run(&first).unwrap(), Recorded::New);
    assert_eq!(store.record_run(&first).unwrap(), Recorded::Already);

    let unknown = case("unknown", 1, CaseSet::Search);
    assert!(matches!(
        store.record_run(&run("b", &unknown, 10, Verdict::Pass)),
        Err(StoreError::MissingReference { .. })
    ));
}

// History is searchable by case, variant and verdict, newest first, and a
// search is bounded.
#[test]
fn runs_are_searched_by_case_variant_and_verdict_newest_first() {
    let (_dir, store) = store();
    let one = case("one", 1, CaseSet::Search);
    let two = case("two", 1, CaseSet::Search);
    store.record_case(&one).unwrap();
    store.record_case(&two).unwrap();
    store
        .record_run(&run("a", &one, 10, Verdict::Pass))
        .unwrap();
    store
        .record_run(&run("b", &one, 20, Verdict::Fail))
        .unwrap();
    let mut candidate = run("c", &two, 30, Verdict::Unknown);
    candidate.variant = "candidate".to_owned();
    store.record_run(&candidate).unwrap();

    let ids = |query: RunQuery| {
        store
            .runs(&query, &nothing())
            .unwrap()
            .into_iter()
            .map(|r| r.run_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(RunQuery::default()),
        ["eval-run_c", "eval-run_b", "eval-run_a"]
    );
    assert_eq!(
        ids(RunQuery {
            case_id: Some("one".to_owned()),
            ..RunQuery::default()
        }),
        ["eval-run_b", "eval-run_a"]
    );
    assert_eq!(
        ids(RunQuery {
            variant: Some("candidate".to_owned()),
            ..RunQuery::default()
        }),
        ["eval-run_c"]
    );
    assert_eq!(
        ids(RunQuery {
            verdict: Some(Verdict::Fail),
            ..RunQuery::default()
        }),
        ["eval-run_b"]
    );
    assert_eq!(
        ids(RunQuery {
            limit: Some(1),
            ..RunQuery::default()
        }),
        ["eval-run_c"]
    );
}

// Every held-out decision is audited, a reader sees only its own cases'
// entries, and nothing can change or remove one.
#[test]
fn the_held_out_audit_is_append_only_and_shows_only_covered_cases() {
    let (_dir, store) = store();
    let principal = PrincipalId::generate();
    let entry = |case: &str, outcome| HeldOutAuditEntry {
        at: at(5),
        principal_id: principal,
        purpose: Some("release".to_owned()),
        action: HeldOutAction::OpenRun,
        target: "eval-run_a".to_owned(),
        case: Some(case.to_owned()),
        outcome,
    };
    store
        .audit(&entry("sealed@1", HeldOutOutcome::Granted))
        .unwrap();
    store
        .audit(&entry("other@1", HeldOutOutcome::Refused))
        .unwrap();

    assert!(store.audit_for(&nothing()).unwrap().is_empty());
    assert_eq!(
        store.audit_for(&covering("sealed", 1)).unwrap(),
        [entry("sealed@1", HeldOutOutcome::Granted)]
    );

    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(
        raw.execute("UPDATE held_out_audit SET outcome = 'GRANTED'", [])
            .is_err()
    );
    assert!(raw.execute("DELETE FROM held_out_audit", []).is_err());
    assert_eq!(store.audit_for(&covering("other", 1)).unwrap().len(), 1);
}

// A person's scores are kept beside the run they score, every one of them; only
// PASS or FAIL; and a held-out run's scores are held-out material.
#[test]
fn rubric_scores_are_kept_beside_their_run_and_hidden_with_it() {
    let (_dir, store) = store();
    let search = case("open", 1, CaseSet::Search);
    let sealed = case("sealed", 1, CaseSet::HeldOut);
    store.record_case(&search).unwrap();
    store.record_case(&sealed).unwrap();
    let open = run("a", &search, 10, Verdict::Unknown);
    let held = run("b", &sealed, 20, Verdict::Unknown);
    store.record_run(&open).unwrap();
    store.record_run(&held).unwrap();
    assert_eq!(
        store.run(&open.run_id, &nothing()).unwrap().unwrap().lab,
        "labs/one"
    );

    let score = |run: &EvalRunEntry, verdict| RubricScore {
        run_id: run.run_id.clone(),
        oracle_index: 1,
        verdict,
        scored_by: PrincipalId::generate(),
        scored_at: at(30),
    };
    store.record_score(&score(&open, Verdict::Fail)).unwrap();
    store.record_score(&score(&open, Verdict::Pass)).unwrap();
    store.record_score(&score(&held, Verdict::Pass)).unwrap();
    assert!(matches!(
        store.record_score(&score(&open, Verdict::Unknown)),
        Err(StoreError::Domain(_))
    ));
    let unknown_run = EvalRunEntry {
        run_id: "eval-run_never".to_owned(),
        ..open.clone()
    };
    assert!(matches!(
        store.record_score(&score(&unknown_run, Verdict::Pass)),
        Err(StoreError::MissingReference { .. })
    ));

    let kept = store.scores_of(&open.run_id, &nothing()).unwrap();
    assert_eq!(
        kept.iter().map(|s| s.verdict).collect::<Vec<_>>(),
        [Verdict::Fail, Verdict::Pass]
    );
    assert!(
        store
            .scores_of(&held.run_id, &nothing())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .scores_of(&held.run_id, &covering("sealed", 1))
            .unwrap()
            .len(),
        1
    );
}

fn experiment(id: &str, recorded: u64) -> ExperimentEntry {
    ExperimentEntry {
        experiment_id: format!("experiment_{id}"),
        manifest_version: 1,
        surface: VariantSurface::Memory,
        baseline_variant: "default".to_owned(),
        candidate_variant: "default-without-memory".to_owned(),
        run_mode: RunModeKind::SealedReplay,
        repetitions: 1,
        seed: format!("{:016x}", 7),
        search_cases: 1,
        held_out_cases: 1,
        recorded_at: at(recorded),
    }
}

fn trial(experiment: &str, run: &EvalRunEntry, arm: TrialArm) -> ExperimentTrialEntry {
    ExperimentTrialEntry {
        experiment_id: format!("experiment_{experiment}"),
        case_id: run.case_id.clone(),
        case_version: run.case_version,
        case_set: run.case_set,
        repetition: 0,
        arm,
        position: u32::from(arm == TrialArm::Candidate),
        run_id: run.run_id.clone(),
        recorded_at: at(9),
    }
}

fn concluded(experiment: &str, phase: CaseSet) -> ExperimentPhaseEntry {
    ExperimentPhaseEntry {
        experiment_id: format!("experiment_{experiment}"),
        phase,
        cases: 1,
        pairs: 1,
        not_comparable_pairs: 0,
        improved_cases: 0,
        regressed_cases: 1,
        hard_gates: Verdict::Pass,
        critical_constraints: Verdict::Unknown,
        completed_at: at(10),
    }
}

// An experiment's manifest is immutable by its digest, so the same experiment
// is recorded once and its entry never changes.
#[test]
fn an_experiment_is_recorded_once_and_listed_newest_first() {
    let (_dir, store) = store();
    store.record_experiment(&experiment("a", 1)).unwrap();
    store.record_experiment(&experiment("b", 2)).unwrap();
    assert!(matches!(
        store.record_experiment(&experiment("a", 3)),
        Err(StoreError::AlreadyExists { .. })
    ));
    let listed: Vec<String> = store
        .experiments(None, None)
        .unwrap()
        .into_iter()
        .map(|e| e.experiment_id)
        .collect();
    assert_eq!(listed, ["experiment_b", "experiment_a"]);
    assert_eq!(
        store.experiment("experiment_a").unwrap(),
        Some(experiment("a", 1))
    );
    assert!(
        store
            .experiments(Some(VariantSurface::Subagents), None)
            .unwrap()
            .is_empty()
    );

    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(
        raw.execute("UPDATE experiments SET repetitions = 2", [])
            .is_err()
    );
}

// A held-out trial is held-out material, and whether the set was exposed is
// answered without naming it.
#[test]
fn a_held_out_trial_is_invisible_without_authority_and_exposure_is_recorded() {
    let (_dir, store) = store();
    let search = case("visible", 1, CaseSet::Search);
    let sealed = case("sealed", 1, CaseSet::HeldOut);
    store.record_case(&search).unwrap();
    store.record_case(&sealed).unwrap();
    store.record_experiment(&experiment("x", 1)).unwrap();
    let runs = [
        run("sb", &search, 1, Verdict::Pass),
        run("sc", &search, 2, Verdict::Pass),
        run("hb", &sealed, 3, Verdict::Pass),
        run("hc", &sealed, 4, Verdict::Fail),
    ];
    for r in &runs {
        store.record_run(r).unwrap();
    }
    for (r, arm) in [
        (&runs[0], TrialArm::Baseline),
        (&runs[1], TrialArm::Candidate),
    ] {
        store.record_trial(&trial("x", r, arm)).unwrap();
    }
    assert!(!store.held_out_exposed("experiment_x").unwrap());
    store
        .record_trial(&trial("x", &runs[2], TrialArm::Baseline))
        .unwrap();
    assert!(store.held_out_exposed("experiment_x").unwrap());
    store
        .record_trial(&trial("x", &runs[3], TrialArm::Candidate))
        .unwrap();
    assert!(matches!(
        store.record_trial(&trial("x", &runs[3], TrialArm::Candidate)),
        Err(StoreError::AlreadyExists { .. })
    ));

    let seen = |covered| -> Vec<String> {
        store
            .trials("experiment_x", &covered)
            .unwrap()
            .into_iter()
            .map(|t| t.run_id)
            .collect()
    };
    assert_eq!(seen(nothing()), ["eval-run_sb", "eval-run_sc"]);
    assert_eq!(
        seen(covering("sealed", 1)),
        ["eval-run_sb", "eval-run_sc", "eval-run_hb", "eval-run_hc"]
    );
}

// What a phase found is recorded once, so a held-out set cannot be run again
// under the same experiment and its verdict cannot be rewritten.
#[test]
fn a_phase_is_concluded_once_and_its_conclusion_never_changes() {
    let (_dir, store) = store();
    assert!(matches!(
        store.record_phase(&concluded("x", CaseSet::Search)),
        Err(StoreError::MissingReference { .. })
    ));
    store.record_experiment(&experiment("x", 1)).unwrap();
    store
        .record_phase(&concluded("x", CaseSet::HeldOut))
        .unwrap();
    store
        .record_phase(&concluded("x", CaseSet::Search))
        .unwrap();
    assert!(matches!(
        store.record_phase(&concluded("x", CaseSet::HeldOut)),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert!(store.held_out_exposed("experiment_x").unwrap());
    let phases = store.phases("experiment_x").unwrap();
    assert_eq!(
        phases.iter().map(|p| p.phase).collect::<Vec<_>>(),
        [CaseSet::Search, CaseSet::HeldOut]
    );
    assert_eq!(phases[1], concluded("x", CaseSet::HeldOut));

    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(
        raw.execute("UPDATE experiment_phases SET regressed_cases = 0", [])
            .is_err()
    );
}

// A regret study is recorded with the run of each route it ran, together and
// once, and is found by the run whose choice it weighs.
#[test]
fn a_regret_study_is_recorded_once_with_its_runs() {
    let (_dir, store) = store();
    let c = case("routed", 1, CaseSet::Search);
    store.record_case(&c).unwrap();
    let chosen = run("chosen", &c, 1, Verdict::Fail);
    let other = run("other", &c, 2, Verdict::Pass);
    store.record_run(&chosen).unwrap();
    store.record_run(&other).unwrap();
    let entry = RoutingRegretEntry {
        regret_id: "routing-regret_a".to_owned(),
        run_id: chosen.run_id.clone(),
        case_id: "routed".to_owned(),
        case_version: 1,
        selected_deployment: "better".to_owned(),
        best_deployment: Some("plain".to_owned()),
        alternatives: 1,
        regret_ppm: Some(500_000),
        recorded_at: at(3),
    };
    let runs = [RoutingRegretRunEntry {
        regret_id: "routing-regret_a".to_owned(),
        deployment: "plain".to_owned(),
        run_id: other.run_id.clone(),
    }];
    store.record_regret(&entry, &runs).unwrap();
    assert!(matches!(
        store.record_regret(&entry, &runs),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert_eq!(
        store.regrets(Some(&chosen.run_id)).unwrap(),
        std::slice::from_ref(&entry)
    );
    assert!(store.regrets(Some(&other.run_id)).unwrap().is_empty());
    assert_eq!(store.regret_runs("routing-regret_a").unwrap(), runs);

    // A study naming a run never recorded is refused whole.
    let orphan = RoutingRegretEntry {
        regret_id: "routing-regret_b".to_owned(),
        ..entry
    };
    let missing = [RoutingRegretRunEntry {
        regret_id: "routing-regret_b".to_owned(),
        deployment: "plain".to_owned(),
        run_id: "eval-run_nowhere".to_owned(),
    }];
    assert!(store.record_regret(&orphan, &missing).is_err());
    assert_eq!(store.regrets(None).unwrap().len(), 1);

    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(
        raw.execute("UPDATE routing_regrets SET regret_ppm = 0", [])
            .is_err()
    );
}

fn benchmark(id: &str, environment: u8, recorded: u64) -> BenchmarkResultEntry {
    BenchmarkResultEntry {
        result_id: format!("benchmark-result_{id}"),
        benchmark: Benchmark::EventCommit,
        size: BenchmarkSize::Smoke,
        commit_id: "abc".to_owned(),
        build_profile: BuildProfile::Release,
        durability: Durability::Full,
        fixture_version: 1,
        environment_digest: digest(environment),
        recorded_at: at(recorded),
    }
}

fn dimension(id: &str) -> BenchmarkDimensionEntry {
    BenchmarkDimensionEntry {
        result_id: format!("benchmark-result_{id}"),
        dimension: "commit".to_owned(),
        unit: BenchmarkUnit::Nanoseconds,
        samples: 200,
        p50: 100,
        p95: 150,
        p99: 200,
    }
}

// A result is kept with each dimension and found within its environment, and a
// regression's acceptance is appended, never changed.
#[test]
fn benchmark_results_are_found_by_environment_and_acceptances_kept() {
    let (_dir, store) = store();
    store
        .record_benchmark(&benchmark("a", 1, 1), &[dimension("a")])
        .unwrap();
    store
        .record_benchmark(&benchmark("b", 1, 2), &[dimension("b")])
        .unwrap();
    store
        .record_benchmark(&benchmark("c", 2, 3), &[dimension("c")])
        .unwrap();
    assert!(matches!(
        store.record_benchmark(&benchmark("a", 1, 1), &[dimension("a")]),
        Err(StoreError::AlreadyExists { .. })
    ));
    let same: Vec<String> = store
        .benchmarks(
            Some(Benchmark::EventCommit),
            Some(BenchmarkSize::Smoke),
            Some(&digest(1)),
            None,
        )
        .unwrap()
        .into_iter()
        .map(|e| e.result_id)
        .collect();
    assert_eq!(same, ["benchmark-result_b", "benchmark-result_a"]);
    assert_eq!(
        store.benchmark_dimensions("benchmark-result_a").unwrap(),
        [dimension("a")]
    );

    let acceptance = BenchmarkAcceptanceEntry {
        result_id: "benchmark-result_b".to_owned(),
        dimension: "commit".to_owned(),
        reason: "an fsync per commit, for durability".to_owned(),
        accepted_by: PrincipalId::generate(),
        accepted_at: at(4),
    };
    store.accept_regression(&acceptance).unwrap();
    assert!(
        store
            .accept_regression(&BenchmarkAcceptanceEntry {
                dimension: "nothing".to_owned(),
                ..acceptance.clone()
            })
            .is_err(),
        "an acceptance names a dimension a result has"
    );
    assert_eq!(
        store.acceptances("benchmark-result_b").unwrap(),
        [acceptance]
    );
    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(
        raw.execute("DELETE FROM benchmark_acceptances", [])
            .is_err()
    );
    assert!(
        raw.execute("UPDATE benchmark_dimensions SET p50 = 1", [])
            .is_err()
    );
}

// A person's promotion from an experiment is recorded once for each thing it
// wrote, and never changed or removed, so what reached a person's configuration
// and on what evidence stays known.
#[test]
fn a_promotion_is_recorded_once_and_is_append_only() {
    let (_dir, store) = store();
    let mut tuned = experiment("tuned", 1);
    tuned.surface = VariantSurface::ContextBudget;
    store.record_experiment(&tuned).unwrap();
    let promotion = oath_core::eval::PromotionEntry {
        experiment_id: tuned.experiment_id.clone(),
        subject: "harness".to_owned(),
        surface: VariantSurface::ContextBudget,
        version: 2,
        digest: "blake3:00".to_owned(),
        promoted_by: oath_core::principal::LOCAL_USER,
        promoted_at: at(5),
    };
    store.record_promotion(&promotion).unwrap();
    assert!(matches!(
        store.record_promotion(&promotion),
        Err(StoreError::AlreadyExists { .. })
    ));
    let mut elsewhere = promotion.clone();
    elsewhere.experiment_id = "experiment_unknown".to_owned();
    assert!(store.record_promotion(&elsewhere).is_err());
    assert_eq!(store.promotions(None).unwrap(), vec![promotion.clone()]);
    assert_eq!(
        store.promotions(Some(&tuned.experiment_id)).unwrap(),
        vec![promotion]
    );
    assert!(store.promotions(Some("experiment_a")).unwrap().is_empty());

    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(
        raw.execute("UPDATE promotions SET version = 3", [])
            .is_err()
    );
    assert!(raw.execute("DELETE FROM promotions", []).is_err());
}

fn finding(id: &str, run: &str, day: &str) -> oath_core::mining::MiningFindingEntry {
    oath_core::mining::MiningFindingEntry {
        finding_id: format!("mining-finding_{id}"),
        mining_run_id: format!("mining-run_{run}"),
        query: oath_core::mining::MiningQuery::RepeatedFileRead,
        session_id: format!("session-{id}"),
        count: 7,
        threshold: 6,
        day: day.to_owned(),
        event_ids: vec!["e1".to_owned(), "e2".to_owned()],
        recorded_at: at(3),
    }
}

fn pass(run: &str, completed: u64, watermark: u64) -> oath_core::mining::MiningRunEntry {
    oath_core::mining::MiningRunEntry {
        mining_run_id: format!("mining-run_{run}"),
        started_at: at(completed),
        completed_at: at(completed),
        watermark,
        sessions: 2,
        findings: 0,
    }
}

// A finding is recorded once, by its identity, whichever pass finds it again; a
// pass records how many it added and the watermark the next starts from;
// nothing a pass or a finding says is changed afterwards.
#[test]
fn a_finding_is_recorded_once_and_a_pass_counts_what_it_added() {
    let (_dir, store) = store();
    assert_eq!(store.last_mining_run().unwrap(), None);
    let added = store
        .record_mining_run(
            &pass("1", 1, 10),
            &[
                finding("a", "1", "2026-10-01"),
                finding("b", "1", "2026-10-01"),
            ],
        )
        .unwrap();
    assert_eq!(added, 2);
    let added = store
        .record_mining_run(
            &pass("2", 2, 20),
            &[
                finding("b", "2", "2026-10-02"),
                finding("c", "2", "2026-10-02"),
            ],
        )
        .unwrap();
    assert_eq!(added, 1);
    let last = store.last_mining_run().unwrap().unwrap();
    assert_eq!((last.watermark, last.findings), (20, 1));
    let found = store.findings(None).unwrap();
    assert_eq!(found.len(), 3);
    // `b` is the first pass's.
    assert_eq!(found[1].mining_run_id, "mining-run_1");
    assert_eq!(found[1].event_ids, ["e1", "e2"]);
    assert!(
        store
            .findings(Some(oath_core::mining::MiningQuery::RouteChanges))
            .unwrap()
            .is_empty()
    );
    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(
        raw.execute("UPDATE mining_findings SET count = 9", [])
            .is_err()
    );
    assert!(
        raw.execute("UPDATE mining_runs SET findings = 9", [])
            .is_err()
    );
}

// Trace projection 2 fingerprints a call's arguments by their canonical form,
// so a session mined before it and again after finds its repeated-read group
// under another name. The group is known by its events, and is recorded once;
// another session's, or another query's over the same events, is its own.
#[test]
fn a_repeated_read_found_again_under_a_new_fingerprint_is_recorded_once() {
    use oath_core::mining::MiningQuery;
    let (_dir, store) = store();
    let mut old = finding("old", "1", "2026-11-20");
    old.session_id = "session-s".to_owned();
    old.event_ids = (1..=6).map(|n| format!("e{n}")).collect();
    assert_eq!(
        store.record_mining_run(&pass("1", 1, 10), &[old]).unwrap(),
        1
    );

    let mut again = finding("new", "2", "2026-11-30");
    again.session_id = "session-s".to_owned();
    again.event_ids = (1..=7).map(|n| format!("e{n}")).collect();
    let mut elsewhere = again.clone();
    elsewhere.finding_id = "mining-finding_elsewhere".to_owned();
    elsewhere.session_id = "session-t".to_owned();
    let mut other_query = again.clone();
    other_query.finding_id = "mining-finding_route".to_owned();
    other_query.query = MiningQuery::RouteChanges;
    let mut other_group = again.clone();
    other_group.finding_id = "mining-finding_other".to_owned();
    other_group.event_ids = (8..=13).map(|n| format!("e{n}")).collect();
    let added = store
        .record_mining_run(
            &pass("2", 2, 20),
            &[again, elsewhere, other_query, other_group],
        )
        .unwrap();
    assert_eq!(added, 3);
    let ids: Vec<String> = store
        .findings(None)
        .unwrap()
        .into_iter()
        .map(|f| f.finding_id)
        .collect();
    assert!(ids.contains(&"mining-finding_old".to_owned()), "{ids:?}");
    assert!(!ids.contains(&"mining-finding_new".to_owned()), "{ids:?}");
    assert_eq!(ids.len(), 4, "{ids:?}");
}

// A draft holds references only, and the person decides it once; an acceptance
// names the case it became.
#[test]
fn a_draft_is_decided_once_and_an_acceptance_names_its_case() {
    use oath_core::mining::{CaseDraftEntry, DraftAuthor, DraftDecision, DraftDecisionEntry};
    let (_dir, store) = store();
    let draft = CaseDraftEntry {
        draft_id: "case-draft_x".to_owned(),
        query: oath_core::mining::MiningQuery::RepeatedFileRead,
        finding_ids: vec!["mining-finding_a".to_owned()],
        author: DraftAuthor::Skeleton,
        spent_micros: 250,
        created_at: at(4),
    };
    store.record_draft(&draft).unwrap();
    assert!(matches!(
        store.record_draft(&draft),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert_eq!(store.drafts().unwrap(), vec![(draft.clone(), None)]);

    let mut decision = DraftDecisionEntry {
        draft_id: draft.draft_id.clone(),
        decision: DraftDecision::Accepted,
        case_id: None,
        case_version: None,
        decided_by: oath_core::principal::LOCAL_USER,
        decided_at: at(5),
    };
    // An acceptance without its case is refused by the store itself.
    assert!(store.decide_draft(&decision).is_err());
    decision.case_id = Some("mined-reads".to_owned());
    decision.case_version = Some(1);
    store.decide_draft(&decision).unwrap();
    assert!(store.decide_draft(&decision).is_err());
    assert_eq!(store.drafts().unwrap(), vec![(draft, Some(decision))]);
    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(raw.execute("DELETE FROM draft_decisions", []).is_err());
}

// The host's own reads, which findings are undrafted, one draft by its id, and
// how many wait, are never the 500-row listings, so past them no finding is
// drafted twice and no draft is left undecidable.
#[test]
fn the_hosts_reads_of_findings_and_drafts_are_never_paged() {
    use oath_core::mining::{CaseDraftEntry, DraftAuthor};
    let (_dir, store) = store();
    let past = oath_store::eval::MAX_ROWS as usize + 20;
    let findings: Vec<_> = (0..past)
        .map(|n| finding(&format!("{n:04}"), "1", "2026-10-01"))
        .collect();
    store
        .record_mining_run(&pass("1", 1, 10), &findings)
        .unwrap();
    assert_eq!(store.undrafted_findings().unwrap().len(), past);

    for n in 0..past {
        store
            .record_draft(&CaseDraftEntry {
                draft_id: format!("case-draft_{n:04}"),
                query: oath_core::mining::MiningQuery::RepeatedFileRead,
                finding_ids: vec![format!("mining-finding_{n:04}")],
                author: DraftAuthor::Skeleton,
                spent_micros: 0,
                created_at: at(4 + n as u64),
            })
            .unwrap();
    }
    assert!(store.undrafted_findings().unwrap().is_empty());
    assert_eq!(store.undecided_drafts().unwrap(), past as u64);
    // The oldest draft, past the listing's page, is still found by its id.
    assert_eq!(
        store.drafts().unwrap().len(),
        oath_store::eval::MAX_ROWS as usize
    );
    assert!(store.draft("case-draft_0000").unwrap().is_some());
}

// A proposal stays in the history with what became of it: the experiment that
// tried it, or the host's refusal with its reason, recorded with it; the
// person's rejection once; nothing changed or removed; and its cost counted
// with drafting's.
#[test]
fn a_proposal_stays_in_the_history_with_its_fate() {
    use oath_core::eval::{ProposalAuthor, ProposalDecision, ProposalDecisionEntry, ProposalEntry};
    let (_dir, store) = store();
    let mut tried = experiment("tried", 1);
    tried.surface = VariantSurface::ContextBudget;
    store.record_experiment(&tried).unwrap();
    let proposal = |id: &str, experiment: Option<&str>| ProposalEntry {
        proposal_id: format!("proposal_{id}"),
        surface: VariantSurface::ContextBudget,
        author: ProposalAuthor::Proposer,
        experiment_id: experiment.map(str::to_owned),
        spent_micros: 100,
        created_at: at(6),
    };
    let decision = |id: &str, decision| ProposalDecisionEntry {
        proposal_id: format!("proposal_{id}"),
        decision,
        reason: "its optional share is outside 0.1 to 0.9".to_owned(),
        decided_by: oath_core::principal::LOCAL_USER,
        decided_at: at(7),
    };
    store
        .record_proposal(&proposal("a", Some("experiment_tried")), None)
        .unwrap();
    store
        .record_proposal(
            &proposal("b", None),
            Some(&decision("b", ProposalDecision::Refused)),
        )
        .unwrap();
    // One experiment tries one proposal.
    assert!(
        store
            .record_proposal(&proposal("c", Some("experiment_tried")), None)
            .is_err()
    );
    store
        .decide_proposal(&decision("a", ProposalDecision::Rejected))
        .unwrap();
    assert!(
        store
            .decide_proposal(&decision("a", ProposalDecision::Rejected))
            .is_err()
    );
    let all = store.proposals(None).unwrap();
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|(_, d)| d.is_some()));
    assert!(
        store
            .proposals(Some(VariantSurface::Profile))
            .unwrap()
            .is_empty()
    );
    // The budget sums the spending ledger, a run that proposed nothing
    // included.
    for (purpose, subject, spent, when) in [
        (oath_core::eval::SpendPurpose::Draft, "case-draft_x", 250, 4),
        (
            oath_core::eval::SpendPurpose::Proposal,
            "proposal_a",
            100,
            6,
        ),
        (
            oath_core::eval::SpendPurpose::Proposal,
            "proposer-run_1",
            40,
            7,
        ),
    ] {
        store
            .record_spending(&oath_core::eval::EvaluationSpendEntry {
                purpose,
                subject: subject.to_owned(),
                spent_micros: spent,
                spent_at: at(when),
            })
            .unwrap();
    }
    assert_eq!(store.evaluation_spent_since(at(4)).unwrap(), 390);
    assert_eq!(store.evaluation_spent_since(at(6)).unwrap(), 140);
    assert!(raw_spending_is_append_only(&store));
    let raw = rusqlite::Connection::open(store.path()).unwrap();
    assert!(raw.execute("DELETE FROM proposals", []).is_err());
    assert!(
        raw.execute("UPDATE proposal_decisions SET reason = 'x'", [])
            .is_err()
    );
}

fn raw_spending_is_append_only(store: &EvalStore) -> bool {
    let raw = rusqlite::Connection::open(store.path()).unwrap();
    raw.execute("DELETE FROM evaluation_spending", []).is_err()
        && raw
            .execute("UPDATE evaluation_spending SET spent_micros = 0", [])
            .is_err()
}

// Experiment history is searched by more than surface: what was proposed,
// promoted, run on its held-out set or regressed, each a fact the store holds
// as metadata.
#[test]
fn experiments_are_searched_by_their_fate() {
    use oath_store::eval::ExperimentSearch;
    let (_dir, store) = store();
    let mut tuned = experiment("tuned", 1);
    tuned.surface = VariantSurface::ContextBudget;
    store.record_experiment(&tuned).unwrap();
    store.record_experiment(&experiment("ablated", 2)).unwrap();
    store
        .record_phase(&concluded("ablated", CaseSet::Search))
        .unwrap();
    store
        .record_promotion(&oath_core::eval::PromotionEntry {
            experiment_id: tuned.experiment_id.clone(),
            subject: "harness".to_owned(),
            surface: VariantSurface::ContextBudget,
            version: 2,
            digest: "blake3:00".to_owned(),
            promoted_by: oath_core::principal::LOCAL_USER,
            promoted_at: at(5),
        })
        .unwrap();
    let ids = |search: ExperimentSearch| -> Vec<String> {
        store
            .search_experiments(&search)
            .unwrap()
            .into_iter()
            .map(|e| e.experiment_id)
            .collect()
    };
    assert_eq!(
        ids(ExperimentSearch::default()),
        ["experiment_ablated", "experiment_tuned"]
    );
    assert_eq!(
        ids(ExperimentSearch {
            promoted: Some(true),
            ..ExperimentSearch::default()
        }),
        ["experiment_tuned"]
    );
    // `concluded` records one regressed case.
    assert_eq!(
        ids(ExperimentSearch {
            regressed: Some(true),
            ..ExperimentSearch::default()
        }),
        ["experiment_ablated"]
    );
    assert!(
        ids(ExperimentSearch {
            held_out_run: Some(true),
            ..ExperimentSearch::default()
        })
        .is_empty()
    );
    assert_eq!(
        ids(ExperimentSearch {
            surface: Some(VariantSurface::Memory),
            since: Some(at(2)),
            proposed: Some(false),
            ..ExperimentSearch::default()
        }),
        ["experiment_ablated"]
    );
}
