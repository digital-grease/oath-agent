//! The harness policy: a variant's policy reaching every compilation and recall
//! of its runs, each of its tables a surface an experiment changes alone, and a
//! person's promotion of what an experiment found into the `harness.toml` every
//! host they start then reads, only once every release gate passed and only
//! while the experiment's baseline is still what they run.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::eval::{CaseSet, Subsystem, VariantSurface};
use oath_core::event::{DomainEvent, RecallPath};
use oath_core::harness::{HarnessPolicy, PolicyTable, ProactiveRecall};
use oath_core::memory::{MemoryType, ScopeAnswer};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::eval::{
    EvalError, ExperimentPlan, Experiments, ExportDirectory, ExportPurpose, Identifiers, Lab,
    PromotionTargets, promote,
};
use oath_runtime::harness::{HARNESS_FILE, HarnessDirectories, HarnessLayer};
use oath_runtime::profiles::ProfileDirectories;
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSetup, CriticalContext, EvalCase, EvalRunRecord, Fixture,
    HarnessVariant, ModelFixture, Oracle, SeedMemory, Timing,
};
use oath_telemetry::experiment::ExperimentManifest;
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::{HeldOutAuthority, SourceRecords, TraceAccess};

const INSPECT: &str = r#"{"path":"src/lib.rs"}"#;

/// A case that reads `src/lib.rs`, needs what it read, and has a memory to
/// recall.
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
            objective: "explain add in the project".into(),
        },
        prompt: format!("what does add do in the project? ({id})"),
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
        seeds: CaseSeeds {
            memories: vec![SeedMemory {
                key: "add".into(),
                content: "add in the project wraps on overflow in release builds".into(),
                r#type: MemoryType::Fact,
                scope: ScopeAnswer::Project,
                corrects: None,
            }],
        },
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

/// The baseline with `table` of its policy changed by `change`.
fn tuned(table: PolicyTable, change: impl FnOnce(&mut HarnessPolicy)) -> HarnessVariant {
    let mut policy = HarnessPolicy::BUILTIN;
    change(&mut policy);
    assert_eq!(HarnessPolicy::BUILTIN.differences(&policy), vec![table]);
    HarnessVariant {
        name: "tuned".into(),
        surface: table.surface(),
        policy: Some(policy),
        ..baseline()
    }
}

fn smaller_budget() -> HarnessVariant {
    tuned(PolicyTable::ContextBudget, |p| {
        p.context.optional_cap_tokens = 3_000;
    })
}

fn full() -> TraceAccess {
    TraceAccess::new(LOCAL_USER).at(TraceVisibility::Full)
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// Run `case` under `variant` in a lab of its own, with its records.
fn run(case: &EvalCase, variant: &HarnessVariant) -> (EvalRunRecord, SourceRecords) {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = Lab::open(
        dir.path(),
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Timing::Synthetic,
        Identifiers::Seeded(0x9),
    )
    .unwrap();
    let record = block_on(lab.run(case, variant, &full(), "run")).expect("the case ran");
    let records = lab.store().load(record.session_id, record.task_id).unwrap();
    (record, records)
}

fn proactive_recalls(records: &SourceRecords) -> usize {
    records
        .events
        .iter()
        .filter(|e| {
            matches!(&e.payload, DomainEvent::MemoryRecalled(r) if r.path == RecallPath::Proactive)
        })
        .count()
}

// The policy a variant carries is the one its run has: the compiler's optional
// budget is its context table's, and proactive recall runs when its recall
// table says.
#[test]
fn a_variants_policy_reaches_every_compilation_and_every_recall() {
    let c = case("budget", CaseSet::Search);
    let (whole, records) = run(&c, &baseline());
    assert!(whole.variant.policy.is_none());
    assert!(!records.manifests.is_empty());
    assert!(
        records
            .manifests
            .values()
            .all(|m| m.optional_budget == Some(24_000)),
        "{:?}",
        records
            .manifests
            .values()
            .map(|m| m.optional_budget)
            .collect::<Vec<_>>()
    );
    assert!(proactive_recalls(&records) >= 1);

    let (_, records) = run(&c, &smaller_budget());
    assert!(
        records
            .manifests
            .values()
            .all(|m| m.optional_budget == Some(3_000))
    );

    let never = tuned(PolicyTable::RecallRequests, |p| {
        p.recall.proactive = ProactiveRecall::Never;
    });
    let (_, records) = run(&c, &never);
    assert_eq!(proactive_recalls(&records), 0);
}

// Each table is a surface of its own, so a candidate changing two mechanisms at
// once is a confound and refused before it runs.
#[test]
fn a_candidate_changing_two_tables_is_refused_as_a_confound() {
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let corpus = corpus();
    let mut both = smaller_budget();
    if let Some(policy) = &mut both.policy {
        policy.tools.max_selected_tools = 4;
    }
    let refused = experiments.plan(&plan(&corpus, both));
    assert!(
        matches!(&refused, Err(EvalError::Case(why)) if why.contains("ToolPresentation")),
        "{refused:?}"
    );
}

fn experiments(dir: &Path) -> Experiments {
    Experiments::new(
        ExportDirectory::open(dir, ExportPurpose::UserRequested).unwrap(),
        Timing::Synthetic,
    )
}

struct Corpus {
    search: Vec<EvalCase>,
    held_out: Vec<EvalCase>,
}

fn corpus() -> Corpus {
    Corpus {
        search: vec![case("first", CaseSet::Search)],
        held_out: vec![case("sealed", CaseSet::HeldOut)],
    }
}

fn plan(corpus: &Corpus, candidate: HarnessVariant) -> ExperimentPlan<'_> {
    ExperimentPlan {
        baseline: baseline(),
        candidate,
        hypothesis: None,
        search: &corpus.search,
        held_out: &corpus.held_out,
        repetitions: 1,
        seed: 3,
        ceiling_micros: None,
    }
}

/// Run `candidate`'s experiment through both phases.
fn concluded(experiments: &Experiments, candidate: HarnessVariant) -> ExperimentManifest {
    let corpus = corpus();
    let manifest = experiments.plan(&plan(&corpus, candidate)).unwrap();
    block_on(experiments.run(&manifest, &corpus.search, &full())).unwrap();
    let access = full().with_held_out(&HeldOutAuthority::for_run(
        LOCAL_USER,
        vec![("sealed".to_owned(), 1)],
        "release check",
    ));
    block_on(experiments.run_held_out(&manifest.id, &corpus.held_out, &access)).unwrap();
    manifest
}

fn targets(root: &Path) -> PromotionTargets {
    PromotionTargets {
        harness: HarnessDirectories {
            system: Some(root.join("system").join(HARNESS_FILE)),
            user: Some(root.join("user").join(HARNESS_FILE)),
        },
        profiles: ProfileDirectories {
            system: None,
            user: Some(root.join("user").join("profiles")),
            project: false,
        },
    }
}

fn now() -> Timestamp {
    Timestamp::from_unix_nanos(1_000_000_000).unwrap()
}

// What an experiment found is promoted only once every release gate passed, by
// a person, into their own harness file, at a version above the policy in
// effect; a host then runs under it, and the promotion is recorded once.
#[test]
fn a_table_promoted_after_every_gate_passed_is_what_a_host_runs_next() {
    let dir = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let corpus = corpus();
    let targets = targets(config.path());

    // Before the held-out phase, the held-out gate is unknown, and blocks.
    let manifest = experiments.plan(&plan(&corpus, smaller_budget())).unwrap();
    block_on(experiments.run(&manifest, &corpus.search, &full())).unwrap();
    let blocked = promote(
        experiments.exports(),
        &manifest.id,
        &targets,
        None,
        LOCAL_USER,
        now(),
    );
    assert!(
        matches!(&blocked, Err(EvalError::Case(why)) if why.contains("HeldOutNoRegression")),
        "{blocked:?}"
    );
    assert!(!targets.harness.user.as_ref().unwrap().exists());

    let dir = crate::scratch::tempdir().unwrap();
    let experiments = self::experiments(dir.path());
    let manifest = concluded(&experiments, smaller_budget());
    let promoted = promote(
        experiments.exports(),
        &manifest.id,
        &targets,
        None,
        LOCAL_USER,
        now(),
    )
    .unwrap();
    assert_eq!(promoted.len(), 1);
    let (entry, path) = &promoted[0];
    assert_eq!(entry.subject, "harness");
    assert_eq!(entry.surface, VariantSurface::ContextBudget);
    assert_eq!(entry.version, 2);
    assert_eq!(path, targets.harness.user.as_ref().unwrap());

    let in_effect = oath_runtime::harness::load(&targets.harness);
    assert_eq!(in_effect.layer, HarnessLayer::User);
    assert_eq!(in_effect.policy.version, 2);
    assert_eq!(in_effect.policy.context.optional_cap_tokens, 3_000);
    assert_eq!(in_effect.policy.ranking, HarnessPolicy::BUILTIN.ranking);
    assert_eq!(
        entry.digest,
        oath_runtime::harness::digest(&in_effect.policy)
    );
    // The person's file gives only the table promoted.
    let file = oath_runtime::harness::read_file(path).unwrap();
    assert_eq!(file.tables(), vec![PolicyTable::ContextBudget]);
    assert_eq!(
        experiments
            .exports()
            .index()
            .promotions(Some(manifest.id.as_str()))
            .unwrap(),
        vec![entry.clone()]
    );

    // Once.
    let again = promote(
        experiments.exports(),
        &manifest.id,
        &targets,
        None,
        LOCAL_USER,
        now(),
    );
    assert!(
        matches!(&again, Err(EvalError::Case(why)) if why.contains("promoted already")),
        "{again:?}"
    );
}

// An experiment measured its candidate against its baseline, so it is promoted
// only while that baseline is the policy in effect; and a subsystem switched
// off in a lab is never promoted into a person's configuration.
#[test]
fn a_stale_baseline_or_a_subsystem_switch_is_not_promoted() {
    let dir = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let targets = targets(config.path());
    let manifest = concluded(&experiments, smaller_budget());

    // The administrator changed the context table since.
    let system = targets.harness.system.as_ref().unwrap();
    std::fs::create_dir_all(system.parent().unwrap()).unwrap();
    std::fs::write(
        system,
        "schema_version = 1\nversion = 2\n[context]\noptional_cap_tokens = 8000\n\
         optional_share = 0.5\ntranscript_tail_messages = 20\n",
    )
    .unwrap();
    let stale = promote(
        experiments.exports(),
        &manifest.id,
        &targets,
        None,
        LOCAL_USER,
        now(),
    );
    assert!(
        matches!(&stale, Err(EvalError::Case(why)) if why.contains("not the experiment's baseline")),
        "{stale:?}"
    );
    assert!(!targets.harness.user.as_ref().unwrap().exists());

    let dir = crate::scratch::tempdir().unwrap();
    let experiments = self::experiments(dir.path());
    let ablation = baseline().without(Subsystem::Memory, "no-memory");
    let manifest = concluded(&experiments, ablation);
    let switched = promote(
        experiments.exports(),
        &manifest.id,
        &targets,
        None,
        LOCAL_USER,
        now(),
    );
    assert!(
        matches!(&switched, Err(EvalError::Case(why)) if why.contains("nothing to promote")),
        "{switched:?}"
    );
    assert!(
        experiments
            .exports()
            .index()
            .promotions(None)
            .unwrap()
            .is_empty()
    );
}
