//! The evaluation store: another database beside `state.db`, indexing cases,
//! runs and comparisons by their metadata form, with held-out rows invisible to
//! a caller its authority does not cover and an audit nothing can change.

use std::collections::BTreeSet;
use std::time::Duration;

use oath_core::Timestamp;
use oath_core::eval::{
    CaseOrigin, CaseSet, Comparability, EvalCaseEntry, EvalRunEntry, HeldOutAction,
    HeldOutAuditEntry, HeldOutOutcome, PromotionVerdict, RubricScore, RunComparisonEntry,
    RunModeKind, Verdict,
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
