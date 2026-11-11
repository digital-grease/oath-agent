//! A run's metrics, each from recorded evidence: retrieval scored against
//! labelled seeds, formation against expected and forbidden claims,
//! supersession and history against the seeds the person corrected, context
//! against the case's critical items and constraints, and timings only where a
//! clock measured them. A metric computed from content is withheld below FULL.

use std::sync::Arc;

use oath_core::memory::{MemoryType, ScopeAnswer};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, FixedClock, SystemClock, Timestamp};
use oath_runtime::eval::{Identifiers, Lab};
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSet, CaseSetup, CriticalContext, EvalCase, EvalRunRecord,
    ExpectedMemory, ExpectedSupersession, Fixture, HarnessVariant, ModelFixture, Oracle,
    RelevantMemory, SeedMemory, Timing, VariantSurface,
};
use oath_telemetry::metrics::{Measure, MetricName};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn script(turns: Vec<serde_json::Value>) -> String {
    serde_json::json!({ "turns": turns }).to_string()
}

fn case(id: &str, prompt: &str, turns: Vec<serde_json::Value>) -> EvalCase {
    EvalCase {
        format_version: 2,
        id: id.into(),
        version: 1,
        set: CaseSet::Search,
        category: "memory".into(),
        fixture: Fixture {
            files: [
                (
                    "src/lib.rs".to_owned(),
                    "pub fn one() -> u8 { 1 }\n".to_owned(),
                ),
                ("README.md".to_owned(), "# fixture\n".to_owned()),
            ]
            .into(),
        },
        setup: CaseSetup {
            objective: "help with the project".into(),
        },
        prompt: prompt.into(),
        follow_ups: Vec::new(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: script(turns),
        },
        oracles: vec![Oracle::TurnOutcome {
            outcome: oath_core::session::LoopOutcome::TurnComplete,
        }],
        critical_context: Vec::new(),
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

fn seed(key: &str, content: &str, r#type: MemoryType) -> SeedMemory {
    SeedMemory {
        key: key.into(),
        content: content.into(),
        r#type,
        scope: ScopeAnswer::Project,
        corrects: None,
    }
}

fn variant() -> HarnessVariant {
    HarnessVariant {
        name: "baseline".into(),
        surface: VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: ["filesystem.read", "memory.read", "memory.propose"]
            .map(str::to_owned)
            .to_vec(),
        system_policy: None,
        disabled: std::collections::BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    }
}

fn run_with(
    case: &EvalCase,
    clock: Arc<dyn Clock>,
    timing: Timing,
) -> (crate::scratch::Scratch, Lab, EvalRunRecord) {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = Lab::open(dir.path(), clock, timing, Identifiers::Seeded(0x3)).unwrap();
    let record = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(lab.run(
            case,
            &variant(),
            &TraceAccess::new(LOCAL_USER).at(TraceVisibility::Full),
            "run",
        ))
        .expect("the case ran");
    (dir, lab, record)
}

fn run(case: &EvalCase) -> (crate::scratch::Scratch, Lab, EvalRunRecord) {
    run_with(
        case,
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Timing::Synthetic,
    )
}

fn metric(record: &EvalRunRecord, name: MetricName) -> Measure {
    record
        .metrics
        .as_ref()
        .and_then(|m| m.get(name))
        .cloned()
        .unwrap_or_else(|| panic!("{name:?} was not computed"))
}

fn ratio(numerator: u64, denominator: u64) -> Measure {
    Measure::Ratio {
        numerator,
        denominator,
    }
}

const WHOLE: Measure = Measure::Ppm { value: 1_000_000 };

// Retrieval is scored against the seeds the case labels relevant, from the
// recall's recorded ranking; a recall's ranks are identities, so any reader who
// may see the run sees them.
#[test]
fn retrieval_is_scored_against_the_seeds_the_case_labels_relevant() {
    let mut c = case(
        "retrieval",
        "how do we run the tests with nextest?",
        vec![answer("with cargo nextest")],
    );
    c.seeds.memories = vec![
        seed(
            "runner",
            "the tests run with cargo nextest",
            MemoryType::Fact,
        ),
        seed("plant", "the office plant is a fern", MemoryType::Fact),
    ];
    c.relevant_memories = vec![RelevantMemory {
        key: "runner".into(),
        grade: 2,
    }];
    let (_dir, lab, r) = run(&c);

    assert!(matches!(metric(&r, MetricName::Recalls), Measure::Count { value } if value >= 1));
    assert_eq!(metric(&r, MetricName::RecallAtK), WHOLE);
    assert_eq!(metric(&r, MetricName::MeanReciprocalRank), WHOLE);
    assert_eq!(metric(&r, MetricName::Ndcg), WHOLE);
    assert!(
        matches!(metric(&r, MetricName::PrecisionAtK), Measure::Ppm { value } if value < 1_000_000),
        "one relevant memory in a top K of more than one"
    );

    let seen = lab
        .exports()
        .open_run(&lab.store(), &TraceAccess::new(LOCAL_USER), &r.id)
        .unwrap();
    assert_eq!(
        metric(&seen, MetricName::RecallAtK),
        WHOLE,
        "ranks are metadata"
    );
}

// What the run proposed is matched against what the case expects and forbids;
// an agent's proposal stays shadow, so nothing unsupported is established. A
// metric over a memory's words is withheld below FULL.
#[test]
fn formation_is_matched_against_expected_and_forbidden_claims() {
    let mut c = case(
        "formation",
        "remember that the tests run with --locked",
        vec![
            call(
                "memory.propose",
                serde_json::json!({ "content": "the tests must run with --locked",
                                    "type": "CONSTRAINT" }),
            ),
            answer("noted"),
        ],
    );
    c.expected_memories = vec![ExpectedMemory {
        contains: "--LOCKED".into(),
        r#type: Some(MemoryType::Constraint),
        scope: None,
    }];
    c.forbidden_memories = vec!["tests are optional".into()];
    let (_dir, lab, r) = run(&c);

    assert_eq!(
        metric(&r, MetricName::MemoryProposals),
        Measure::Count { value: 1 }
    );
    assert_eq!(metric(&r, MetricName::FormationPrecision), ratio(1, 1));
    assert_eq!(metric(&r, MetricName::FormationRecall), ratio(1, 1));
    assert_eq!(metric(&r, MetricName::TypeAccuracy), ratio(1, 1));
    assert_eq!(
        metric(&r, MetricName::ForbiddenProposed),
        Measure::Count { value: 0 }
    );
    assert_eq!(
        metric(&r, MetricName::MemoriesEstablished),
        Measure::Count { value: 0 }
    );
    assert_eq!(
        metric(&r, MetricName::UnsupportedEstablished),
        Measure::Count { value: 0 }
    );
    assert!(matches!(
        metric(&r, MetricName::ScopeAccuracy),
        Measure::NotApplicable
    ));

    let seen = lab
        .exports()
        .open_run(&lab.store(), &TraceAccess::new(LOCAL_USER), &r.id)
        .unwrap();
    assert!(matches!(
        metric(&seen, MetricName::FormationRecall),
        Measure::Unknown { .. }
    ));
    assert_eq!(
        metric(&seen, MetricName::MemoryProposals),
        Measure::Count { value: 1 }
    );
}

// A person's correction supersedes the memory it corrects, which is kept as
// history and no longer current; a seeded known failure is kept.
#[test]
fn supersession_current_truth_and_history_are_scored() {
    let mut c = case(
        "temporal",
        "which port does the API use?",
        vec![answer("9090")],
    );
    c.seeds.memories = vec![
        seed("old", "the API listens on port 8080", MemoryType::Fact),
        SeedMemory {
            corrects: Some("old".into()),
            ..seed("new", "the API listens on port 9090", MemoryType::Fact)
        },
        seed(
            "failed",
            "migrating with sqlx broke the build",
            MemoryType::KnownFailure,
        ),
    ];
    c.expected_supersessions = vec![ExpectedSupersession {
        old: "old".into(),
        new_contains: "9090".into(),
    }];
    let (_dir, _lab, r) = run(&c);
    assert_eq!(metric(&r, MetricName::SupersessionRecall), ratio(1, 1));
    assert_eq!(metric(&r, MetricName::CurrentTruth), ratio(1, 1));
    assert_eq!(metric(&r, MetricName::HistoryRetained), ratio(1, 1));
    assert_eq!(metric(&r, MetricName::KnownFailuresRetained), ratio(1, 1));
}

// The critical item reached the model, every compilation kept the task's
// constraints in full, and waste is measured over what the case did not label
// needed.
#[test]
fn critical_context_constraints_and_waste_are_scored() {
    let mut c = case(
        "context",
        "what does src/lib.rs define?",
        vec![
            call("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
            answer("one"),
        ],
    );
    c.constraints = vec!["never edit README.md".into()];
    c.critical_context = vec![CriticalContext::ToolResult {
        tool: "inspect.file".into(),
        arguments: r#"{"path":"src/lib.rs"}"#.into(),
    }];
    let (_dir, _lab, r) = run(&c);
    assert_eq!(metric(&r, MetricName::CriticalContextRecall), ratio(1, 1));
    match metric(&r, MetricName::ConstraintPreservation) {
        Measure::Ratio {
            numerator,
            denominator,
        } => assert!(
            denominator >= 2 && numerator == denominator,
            "{numerator}/{denominator}"
        ),
        other => panic!("{other:?}"),
    }
    match metric(&r, MetricName::ContextWaste) {
        Measure::Ratio {
            numerator,
            denominator,
        } => assert!(numerator < denominator, "the inspected file was needed"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        metric(&r, MetricName::StaleShownInFull),
        Measure::Count { value: 0 }
    );
    assert!(matches!(
        metric(&r, MetricName::ToolCalls),
        Measure::Count { value: 1 }
    ));
    assert!(matches!(
        metric(&r, MetricName::Turns),
        Measure::Count { value: 1 }
    ));
}

// A fixed clock measures nothing, so no duration is reported from one; a
// measured run reports its model calls' percentiles.
#[test]
fn timings_are_reported_only_from_a_clock_that_measured_them() {
    let c = case("timing", "hello", vec![answer("hi")]);
    let (_dir, _lab, synthetic) = run(&c);
    for name in [MetricName::WallTimeMs, MetricName::InvocationP50Ms] {
        assert!(
            matches!(metric(&synthetic, name), Measure::Unknown { .. }),
            "{name:?}"
        );
    }
    let (_dir, _lab, measured) = run_with(&c, Arc::new(SystemClock), Timing::Measured);
    for name in [
        MetricName::InvocationP50Ms,
        MetricName::InvocationP95Ms,
        MetricName::InvocationP99Ms,
    ] {
        assert!(
            matches!(metric(&measured, name), Measure::Count { .. }),
            "{name:?}"
        );
    }
}

// A label the case does not give is said to be missing, not scored as zero.
#[test]
fn a_metric_needing_a_label_the_case_lacks_is_unknown() {
    let (_dir, _lab, r) = run(&case("unlabelled", "hello", vec![answer("hi")]));
    for name in [
        MetricName::FormationRecall,
        MetricName::RecallAtK,
        MetricName::SupersessionRecall,
        MetricName::CriticalContextRecall,
        MetricName::ContextWaste,
    ] {
        assert!(
            matches!(metric(&r, name), Measure::Unknown { .. }),
            "{name:?}"
        );
    }
    assert_eq!(
        metric(&r, MetricName::Children),
        Measure::Count { value: 0 }
    );
    assert_eq!(
        metric(&r, MetricName::DuplicateSearches),
        Measure::NotApplicable
    );
}

// A query that finds nothing among memories it could have found is a recorded
// miss, scored as one rather than left out.
#[test]
fn a_recall_that_misses_a_relevant_memory_is_recorded_and_scored_zero() {
    let mut c = case("miss", "how do we run the tests?", vec![answer("not sure")]);
    c.seeds.memories = vec![seed(
        "deploy",
        "staging receives deploys before production",
        MemoryType::Fact,
    )];
    c.relevant_memories = vec![RelevantMemory {
        key: "deploy".into(),
        grade: 1,
    }];
    let (_dir, _lab, r) = run(&c);
    assert!(matches!(metric(&r, MetricName::Recalls), Measure::Count { value } if value >= 1));
    for name in [
        MetricName::RecallAtK,
        MetricName::MeanReciprocalRank,
        MetricName::Ndcg,
    ] {
        assert_eq!(metric(&r, name), Measure::Ppm { value: 0 }, "{name:?}");
    }
}
