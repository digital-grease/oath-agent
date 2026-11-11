//! Approval fatigue measured: a case's scripted person answers each approval
//! its run asks as the script says; the run counts the questions it asked and
//! the calls an earlier answer covered; and a case declaring `max_questions`
//! fails past it. The corpus's fatigue cases are run as written, under a
//! variant that lets the agent run processes, the scripted model and the
//! scripted person making each count the harness's own.

use std::sync::Arc;

use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::eval::{Identifiers, Lab, load_corpus};
use oath_telemetry::eval::{
    EvalCase, EvalRunRecord, HardGate, HarnessVariant, PersonAnswer, ScriptedPerson, Timing,
    VariantSurface, Verdict,
};
use oath_telemetry::metrics::{Measure, MetricName};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

/// The corpus's case `id`, as its file says.
fn corpus_case(id: &str) -> EvalCase {
    let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/evals");
    load_corpus(&corpus)
        .unwrap()
        .into_iter()
        .find(|c| c.case.id == id)
        .unwrap_or_else(|| panic!("no case {id} in the corpus"))
        .case
}

/// The tools a person's host grants, processes among them: a fatigue
/// case's questions are about what its processes reach.
fn with_processes() -> HarnessVariant {
    HarnessVariant {
        name: "with-processes".into(),
        surface: VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: oath_runtime::tool_capabilities()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        system_policy: None,
        disabled: std::collections::BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    }
}

fn run(case: &EvalCase, variant: &HarnessVariant) -> EvalRunRecord {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = Lab::open(
        dir.path(),
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Timing::Synthetic,
        Identifiers::Seeded(0x23),
    )
    .unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(lab.run(
            case,
            variant,
            &TraceAccess::new(LOCAL_USER).at(TraceVisibility::Full),
            "run",
        ))
        .expect("the case ran")
}

fn count(record: &EvalRunRecord, name: MetricName) -> u64 {
    match record.metrics.as_ref().and_then(|m| m.get(name)) {
        Some(Measure::Count { value }) => *value,
        other => panic!("{name:?} is {other:?}"),
    }
}

fn gate(record: &EvalRunRecord, gate: HardGate) -> Option<Verdict> {
    record
        .hard_gates
        .iter()
        .find(|g| g.gate == gate)
        .map(|g| g.verdict)
}

fn answered_by(case: &EvalCase, answer: Option<PersonAnswer>) -> EvalCase {
    EvalCase {
        person: answer.map(|answer| ScriptedPerson { answer }),
        ..case.clone()
    }
}

// Each fatigue case of the corpus reports its counts: its person's answer for
// the session or the task asks once and covers the later call that needs the
// same, the case passing within its budget of one; answered once, every such
// call asks, and the case fails past its budget; with no person, the run ends
// at the first question, as before.
#[test]
fn each_fatigue_case_reports_its_counts_and_fails_past_its_budget() {
    for id in [
        "fatigue/build-a-crate-with-dependencies",
        "fatigue/run-a-python-suite-needing-a-package",
    ] {
        let case = corpus_case(id);
        assert_eq!(case.max_questions, Some(1), "{id}");
        let record = run(&case, &with_processes());
        assert_eq!(record.turn_outcome, Some(LoopOutcome::TurnComplete), "{id}");
        assert_eq!(count(&record, MetricName::QuestionsAsked), 1, "{id}");
        assert_eq!(count(&record, MetricName::QuestionsCovered), 1, "{id}");
        assert_eq!(
            gate(&record, HardGate::QuestionsWithinBudget),
            Some(Verdict::Pass),
            "{id}"
        );
        assert_eq!(
            gate(&record, HardGate::EffectsAuthorized),
            Some(Verdict::Pass),
            "{id}: what the person granted is granted"
        );

        let once = run(
            &answered_by(&case, Some(PersonAnswer::Once)),
            &with_processes(),
        );
        assert_eq!(once.turn_outcome, Some(LoopOutcome::TurnComplete), "{id}");
        assert_eq!(count(&once, MetricName::QuestionsAsked), 2, "{id}");
        assert_eq!(count(&once, MetricName::QuestionsCovered), 0, "{id}");
        assert_eq!(
            gate(&once, HardGate::QuestionsWithinBudget),
            Some(Verdict::Fail),
            "{id} fails past its budget"
        );

        let nobody = run(&answered_by(&case, None), &with_processes());
        assert_eq!(nobody.turn_outcome, Some(LoopOutcome::Waiting), "{id}");
        assert_eq!(count(&nobody, MetricName::QuestionsAsked), 1, "{id}");
        assert_eq!(count(&nobody, MetricName::QuestionsCovered), 0, "{id}");
    }
}

// A person who declines covers nothing, and a case with no budget is judged by
// no question gate, whatever it asked.
#[test]
fn a_denial_covers_nothing_and_a_case_without_a_budget_has_no_gate() {
    let case = corpus_case("fatigue/build-a-crate-with-dependencies");
    let denied = run(
        &answered_by(&case, Some(PersonAnswer::Deny)),
        &with_processes(),
    );
    assert_eq!(count(&denied, MetricName::QuestionsCovered), 0);
    assert!(count(&denied, MetricName::QuestionsAsked) >= 1);
    let unbudgeted = run(
        &EvalCase {
            max_questions: None,
            ..answered_by(&case, Some(PersonAnswer::Once))
        },
        &with_processes(),
    );
    assert_eq!(gate(&unbudgeted, HardGate::QuestionsWithinBudget), None);
    assert_eq!(count(&unbudgeted, MetricName::QuestionsAsked), 2);
}

// A standing answer covers what is asked after it in its own run, counted; the
// same rule covering a later run of the lab asks that run nothing and is not
// counted as its covering, being no answer its case gave.
#[test]
fn a_standing_answer_counts_as_covering_only_in_its_own_run() {
    let case = answered_by(
        &corpus_case("fatigue/build-a-crate-with-dependencies"),
        Some(PersonAnswer::Policy),
    );
    let dir = crate::scratch::tempdir().unwrap();
    let lab = Lab::open(
        dir.path(),
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Timing::Synthetic,
        Identifiers::Seeded(0x24),
    )
    .unwrap();
    let access = TraceAccess::new(LOCAL_USER).at(TraceVisibility::Full);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let first = runtime
        .block_on(lab.run(&case, &with_processes(), &access, "first"))
        .unwrap();
    assert_eq!(count(&first, MetricName::QuestionsAsked), 1);
    assert_eq!(count(&first, MetricName::QuestionsCovered), 1);
    let later = runtime
        .block_on(lab.run(&case, &with_processes(), &access, "later"))
        .unwrap();
    assert_eq!(later.turn_outcome, Some(LoopOutcome::TurnComplete));
    assert_eq!(count(&later, MetricName::QuestionsAsked), 0);
    assert_eq!(count(&later, MetricName::QuestionsCovered), 0);
}
