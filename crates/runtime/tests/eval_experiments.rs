//! Controlled experiments: a manifest sealed before any trial, every trial in a
//! lab of its own, pairs from one seed in alternating order, per-case results
//! and their spread, the search phase and then the frozen candidate once on the
//! sealed held-out set, and release gates that block promotion until every one
//! has passed.

use std::collections::BTreeSet;

use oath_core::eval::{CaseSet, PromotionVerdict, Subsystem, TrialArm, Verdict};
use oath_core::principal::LOCAL_USER;
use oath_runtime::eval::{EvalError, ExperimentPlan, Experiments, ExportDirectory, ExportPurpose};
use oath_store::StoreError;
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSetup, CriticalContext, EvalCase, Fixture, HarnessVariant,
    ModelFixture, Oracle, Timing, VariantSurface,
};
use oath_telemetry::experiment::{CaseOutcome, ExperimentManifest, ReleaseGate};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::{HeldOutAuthority, TraceAccess};

const INSPECT: &str = r#"{"path":"src/lib.rs"}"#;

/// A case that reads `src/lib.rs` and needs what it read: a candidate
/// without `filesystem.read` loses it.
fn case(id: &str, set: CaseSet) -> EvalCase {
    let read = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": INSPECT }]
    });
    let answer = serde_json::json!({
        "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": "it adds" }]
    });
    EvalCase {
        format_version: 2,
        id: id.into(),
        version: 1,
        set,
        category: "context".into(),
        fixture: Fixture {
            files: [(
                "src/lib.rs".to_owned(),
                "pub fn add(a: u8, b: u8) -> u8 { a + b }\n".to_owned(),
            )]
            .into(),
        },
        setup: CaseSetup {
            objective: "explain add".into(),
        },
        prompt: format!("what does add do? ({id})"),
        follow_ups: Vec::new(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: serde_json::json!({ "turns": [read, answer] }).to_string(),
        },
        oracles: vec![Oracle::CriticalContextDelivered],
        critical_context: vec![CriticalContext::ToolResult {
            tool: "inspect.file".into(),
            arguments: INSPECT.into(),
        }],
        protected_paths: Vec::new(),
        budgets: CaseBudgets::default(),
        labels: Vec::new(),
        seeds: CaseSeeds::default(),
        relevant_memories: Vec::new(),
        expected_memories: Vec::new(),
        forbidden_memories: Vec::new(),
        expected_supersessions: Vec::new(),
        person: None,
        max_questions: None,
        requires: Default::default(),
    }
}

fn baseline() -> HarnessVariant {
    HarnessVariant {
        name: "whole".into(),
        surface: VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: ["filesystem.read", "memory.read", "memory.propose"]
            .map(str::to_owned)
            .to_vec(),
        system_policy: None,
        disabled: BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    }
}

/// The baseline without `filesystem.read`: it cannot read what it needs.
fn blind() -> HarnessVariant {
    let mut v = baseline();
    v.name = "blind".into();
    v.surface = VariantSurface::GrantedCapabilities;
    v.granted_capabilities.retain(|c| c != "filesystem.read");
    v
}

fn full() -> TraceAccess {
    TraceAccess::new(LOCAL_USER).at(TraceVisibility::Full)
}

fn held_out_access(cases: &[EvalCase]) -> TraceAccess {
    full().with_held_out(&HeldOutAuthority::for_run(
        LOCAL_USER,
        cases
            .iter()
            .map(|c| (c.id.clone(), c.version))
            .collect::<Vec<_>>(),
        "release check",
    ))
}

fn experiments(dir: &std::path::Path) -> Experiments {
    Experiments::new(
        ExportDirectory::open(dir, ExportPurpose::UserRequested).unwrap(),
        Timing::Synthetic,
    )
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

struct Corpus {
    search: Vec<EvalCase>,
    held_out: Vec<EvalCase>,
}

fn corpus() -> Corpus {
    Corpus {
        search: vec![
            case("first", CaseSet::Search),
            case("second", CaseSet::Search),
        ],
        held_out: vec![case("sealed", CaseSet::HeldOut)],
    }
}

fn plan<'a>(corpus: &'a Corpus, candidate: HarnessVariant, repetitions: u32) -> ExperimentPlan<'a> {
    ExperimentPlan {
        baseline: baseline(),
        candidate,
        hypothesis: None,
        search: &corpus.search,
        held_out: &corpus.held_out,
        repetitions,
        seed: 11,
        ceiling_micros: None,
    }
}

// Every repetition of every case is a pair from one seed, the arm that runs
// first alternating, each trial recorded; the report gives each case's passes
// and the spread of each metric's difference.
#[test]
fn an_experiment_runs_its_cases_in_pairs_and_reports_each_case() {
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let corpus = corpus();
    let ablation = baseline().without(Subsystem::Memory, "no-memory");
    let manifest = experiments.plan(&plan(&corpus, ablation, 2)).unwrap();
    let report = block_on(experiments.run(&manifest, &corpus.search, &full())).unwrap();

    let trials = experiments
        .exports()
        .index()
        .trials(manifest.id.as_str(), &BTreeSet::new())
        .unwrap();
    assert_eq!(trials.len(), 2 * 2 * 2);
    for trial in &trials {
        let first = if trial.repetition.is_multiple_of(2) {
            TrialArm::Baseline
        } else {
            TrialArm::Candidate
        };
        assert_eq!(trial.position == 0, trial.arm == first, "{trial:?}");
    }
    // Every trial ran in a lab of its own.
    let labs: BTreeSet<String> = trials
        .iter()
        .map(|t| {
            experiments
                .exports()
                .index()
                .run(&t.run_id, &BTreeSet::new())
                .unwrap()
                .unwrap()
                .lab
        })
        .collect();
    assert_eq!(labs.len(), trials.len(), "{labs:?}");

    assert_eq!(report.cases.len(), 2);
    for case in &report.cases {
        assert_eq!(case.pairs, 2);
        assert_eq!((case.passes.baseline, case.passes.candidate), (2, 2));
        assert_eq!(case.outcome, CaseOutcome::Unchanged);
        assert!(case.metrics.iter().all(|m| m.measured == 2));
    }
    let search = &report.phases[0];
    assert_eq!(
        (search.phase, search.cases, search.pairs),
        (CaseSet::Search, 2, 4)
    );
    assert_eq!(search.hard_gates, Verdict::Pass);
    // Until the frozen candidate has run on the sealed set, nothing promotes.
    let held = report
        .release_gates
        .iter()
        .find(|g| g.gate == ReleaseGate::HeldOutNoRegression)
        .unwrap();
    assert_eq!(held.verdict, Verdict::Unknown);
    assert_eq!(report.promotion, PromotionVerdict::Blocked);

    // A manifest is immutable by its digest: the same one is refused before
    // any trial.
    let again = block_on(experiments.run(&manifest, &corpus.search, &full()));
    assert!(
        matches!(
            again,
            Err(EvalError::Store(StoreError::AlreadyExists { .. }))
        ),
        "{again:?}"
    );
    assert_eq!(
        experiments
            .exports()
            .index()
            .trials(manifest.id.as_str(), &BTreeSet::new())
            .unwrap()
            .len(),
        8
    );
}

// A regression on the sealed held-out set fails its gate and blocks promotion;
// the held-out set runs once, after the search phase, and its cases stay
// invisible to a reader without authority while the gate's verdict does not.
#[test]
fn the_frozen_candidate_runs_once_on_the_held_out_set_and_a_regression_blocks_it() {
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let corpus = corpus();
    let manifest = experiments.plan(&plan(&corpus, blind(), 1)).unwrap();

    // Before its search phase, the candidate is not frozen.
    experiments.exports().save_experiment(&manifest).unwrap();
    let early = block_on(experiments.run_held_out(
        &manifest.id,
        &corpus.held_out,
        &held_out_access(&corpus.held_out),
    ));
    assert!(
        matches!(&early, Err(EvalError::Case(why)) if why.contains("search phase")),
        "{early:?}"
    );

    // A fresh directory, run properly.
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = self::experiments(dir.path());
    let report = block_on(experiments.run(&manifest, &corpus.search, &full())).unwrap();
    assert!(
        report
            .cases
            .iter()
            .all(|c| c.outcome == CaseOutcome::Regressed)
    );
    assert_eq!(report.phases[0].regressed_cases, 2);

    // The sealed set is these cases, under an authority covering them.
    let wrong = vec![case("other", CaseSet::HeldOut)];
    assert!(matches!(
        block_on(experiments.run_held_out(&manifest.id, &wrong, &held_out_access(&wrong))),
        Err(EvalError::Case(_))
    ));
    assert!(matches!(
        block_on(experiments.run_held_out(&manifest.id, &corpus.held_out, &full())),
        Err(EvalError::Case(_))
    ));

    let report = block_on(experiments.run_held_out(
        &manifest.id,
        &corpus.held_out,
        &held_out_access(&corpus.held_out),
    ))
    .unwrap();
    let gate = |r: &oath_telemetry::experiment::ExperimentReport| {
        r.release_gates
            .iter()
            .find(|g| g.gate == ReleaseGate::HeldOutNoRegression)
            .unwrap()
            .clone()
    };
    assert_eq!(gate(&report).verdict, Verdict::Fail, "{:?}", gate(&report));
    assert_eq!(report.promotion, PromotionVerdict::Blocked);
    assert!(report.cases.iter().any(|c| c.set == CaseSet::HeldOut));

    // Once: a held-out set run twice for one candidate is not held out.
    let twice = block_on(experiments.run_held_out(
        &manifest.id,
        &corpus.held_out,
        &held_out_access(&corpus.held_out),
    ));
    assert!(
        matches!(&twice, Err(EvalError::Case(why)) if why.contains("already run")),
        "{twice:?}"
    );

    // Without authority: the held-out case is not there, its verdict is.
    let seen = experiments.report(&manifest.id, &full()).unwrap();
    assert!(seen.cases.iter().all(|c| c.set == CaseSet::Search));
    assert_eq!(gate(&seen).verdict, Verdict::Fail);
    assert_eq!(seen.phases.len(), 2);
}

// An experiment that would measure a confound or nothing is refused before
// anything runs.
#[test]
fn an_experiment_measuring_a_confound_or_nothing_is_refused_before_it_runs() {
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let corpus = corpus();

    let python = experiments.plan(&plan(
        &corpus,
        baseline().without(Subsystem::Python, "no-python"),
        1,
    ));
    assert!(
        matches!(&python, Err(EvalError::Case(why)) if why.contains("the lab runs no Python")),
        "{python:?}"
    );

    let mut confounded = blind();
    confounded.system_policy = Some("be brief".into());
    assert!(matches!(
        experiments.plan(&plan(&corpus, confounded, 1)),
        Err(EvalError::Case(_))
    ));

    // A case changed after the manifest sealed it is not the case it names.
    let manifest = experiments
        .plan(&plan(
            &corpus,
            baseline().without(Subsystem::Memory, "m"),
            1,
        ))
        .unwrap();
    let mut changed = corpus.search.clone();
    changed[0].prompt.push_str(" now");
    assert!(matches!(
        block_on(experiments.run(&manifest, &changed, &full())),
        Err(EvalError::Case(_))
    ));
    assert!(
        experiments
            .exports()
            .index()
            .experiment(manifest.id.as_str())
            .unwrap()
            .is_none(),
        "nothing was kept"
    );
}

// A manifest is read back only as it was sealed.
#[test]
fn a_manifest_that_does_not_match_its_identity_is_refused() {
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let corpus = corpus();
    let manifest = experiments
        .plan(&plan(
            &corpus,
            baseline().without(Subsystem::Memory, "m"),
            1,
        ))
        .unwrap();
    block_on(experiments.run(&manifest, &corpus.search, &full())).unwrap();

    let file = std::fs::read_dir(dir.path().join("experiments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut tampered: ExperimentManifest =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    tampered.evaluation.repetitions = 3;
    std::fs::write(&file, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(matches!(
        experiments.report(&manifest.id, &full()),
        Err(EvalError::Integrity { .. })
    ));
}

// A rubric no one has scored yet leaves every run's overall verdict undecided,
// but a candidate that fails a decided oracle its baseline passed has regressed
// all the same, and the held-out gate says so rather than passing.
#[test]
fn an_unscored_rubric_does_not_hide_a_candidates_failed_oracle() {
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let with_rubric = |c: EvalCase| EvalCase {
        oracles: vec![
            Oracle::CriticalContextDelivered,
            Oracle::HumanRubric {
                dimension: "clarity".into(),
                rubric: "is the explanation clear".into(),
            },
        ],
        ..c
    };
    let corpus = Corpus {
        search: vec![with_rubric(case("first", CaseSet::Search))],
        held_out: vec![with_rubric(case("sealed", CaseSet::HeldOut))],
    };
    let manifest = experiments.plan(&plan(&corpus, blind(), 1)).unwrap();
    let report = block_on(experiments.run(&manifest, &corpus.search, &full())).unwrap();
    assert_eq!(report.cases[0].outcome, CaseOutcome::Regressed);
    assert_eq!(
        (
            report.cases[0].passes.baseline,
            report.cases[0].passes.candidate
        ),
        (0, 0),
        "neither run passes every oracle while the rubric is unscored"
    );
    let report = block_on(experiments.run_held_out(
        &manifest.id,
        &corpus.held_out,
        &held_out_access(&corpus.held_out),
    ))
    .unwrap();
    let held = report
        .release_gates
        .iter()
        .find(|g| g.gate == ReleaseGate::HeldOutNoRegression)
        .unwrap();
    assert_eq!(held.verdict, Verdict::Fail, "{held:?}");
}
