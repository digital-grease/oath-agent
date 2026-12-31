//! Switching a subsystem off for a lab's run: each switch named, each one's
//! effect visible in the run's own records, the subsystems a run had recorded
//! beside it, and what a lab does not have reported as not there to switch
//! rather than as switched off.

use std::collections::BTreeSet;
use std::sync::Arc;

use oath_core::eval::{Subsystem, SubsystemState};
use oath_core::event::DomainEvent;
use oath_core::memory::{MemoryType, ScopeAnswer};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::EmbeddingConfig;
use oath_runtime::eval::{Identifiers, Lab};
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSet, CaseSetup, Closure, Dependency, EvalCase, EvalRunRecord,
    Fixture, HardGate, HarnessVariant, ModelFixture, Oracle, RunMode, SeedMemory, Timing,
    VariantSurface, Verdict,
};
use oath_telemetry::metrics::{Measure, MetricName};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::{SourceRecords, TraceAccess};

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

fn case(prompt: &str, turns: Vec<serde_json::Value>) -> EvalCase {
    EvalCase {
        format_version: 2,
        id: "ablation".into(),
        version: 1,
        set: CaseSet::Search,
        category: "ablation".into(),
        fixture: Fixture {
            files: [(
                "src/lib.rs".to_owned(),
                "pub fn add(a: u8, b: u8) -> u8 { a + b }\n".to_owned(),
            )]
            .into(),
        },
        setup: CaseSetup {
            objective: "help with the project".into(),
        },
        prompt: prompt.into(),
        follow_ups: Vec::new(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: serde_json::json!({ "turns": turns }).to_string(),
        },
        oracles: vec![Oracle::TurnOutcome {
            outcome: oath_core::session::LoopOutcome::TurnComplete,
        }],
        critical_context: Vec::new(),
        protected_paths: Vec::new(),
        budgets: CaseBudgets::default(),
        labels: Vec::new(),
        seeds: CaseSeeds {
            memories: vec![SeedMemory {
                key: "runner".into(),
                content: "the tests run with cargo nextest".into(),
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

fn variant(disabled: &[Subsystem], grants: &[&str]) -> HarnessVariant {
    HarnessVariant {
        name: if disabled.is_empty() {
            "whole".into()
        } else {
            "ablated".into()
        },
        surface: disabled
            .first()
            .map_or(VariantSurface::None, |s| VariantSurface::of(*s)),
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: [
            "filesystem.read",
            "memory.read",
            "memory.propose",
            "agents.spawn",
            "agents.cancel",
        ]
        .iter()
        .chain(grants)
        .map(|c| (*c).to_owned())
        .collect(),
        system_policy: None,
        disabled: disabled.iter().copied().collect::<BTreeSet<_>>(),
        profiles: Vec::new(),
        policy: None,
    }
}

fn lab(dir: &std::path::Path) -> Lab {
    Lab::open(
        dir,
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Timing::Synthetic,
        Identifiers::Seeded(0x5),
    )
    .unwrap()
}

fn run_in(lab: &Lab, case: &EvalCase, variant: &HarnessVariant) -> EvalRunRecord {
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

/// Run `case` under `variant` in a lab of its own, with its records.
fn run(case: &EvalCase, variant: &HarnessVariant) -> (EvalRunRecord, SourceRecords) {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = lab(dir.path());
    let record = run_in(&lab, case, variant);
    let records = lab.store().load(record.session_id, record.task_id).unwrap();
    (record, records)
}

fn state(record: &EvalRunRecord, subsystem: Subsystem) -> SubsystemState {
    record
        .subsystems
        .iter()
        .find(|r| r.subsystem == subsystem)
        .unwrap_or_else(|| panic!("{subsystem:?} was not reported"))
        .state
}

fn count(records: &SourceRecords, pick: impl Fn(&DomainEvent) -> bool) -> usize {
    records.events.iter().filter(|e| pick(&e.payload)).count()
}

/// The error a failed operation recorded, for each operation that failed.
fn failures(records: &SourceRecords) -> Vec<String> {
    records
        .events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::OperationFailed(failed) => Some(failed.error.clone()),
            _ => None,
        })
        .collect()
}

/// How many calls to `tool` the run requested: a call to a tool the host
/// does not offer is never requested, only answered with a note.
fn requested(records: &SourceRecords, tool: &str) -> usize {
    count(
        records,
        |p| matches!(p, DomainEvent::ToolCallRequested(r) if r.tool_name == tool),
    )
}

fn metric(record: &EvalRunRecord, name: MetricName) -> Measure {
    record
        .metrics
        .as_ref()
        .and_then(|m| m.get(name))
        .cloned()
        .unwrap()
}

// With memory off nothing is recalled, no memory tool is offered, and the person's
// "remember" is not proposed. What the person stated before the run is still stated: the
// switch is the harness's use of memory.
#[test]
fn with_memory_off_nothing_is_recalled_no_memory_tool_runs_and_nothing_is_proposed() {
    let c = case(
        "remember that the build uses make",
        vec![
            call("memory.search", serde_json::json!({ "query": "tests" })),
            answer("done"),
        ],
    );
    let proposals = |records: &SourceRecords| {
        count(records, |p| {
            matches!(p, DomainEvent::MemoryProposalCreated(_))
        })
    };
    let (whole, on) = run(&c, &variant(&[], &[]));
    assert_eq!(state(&whole, Subsystem::Memory), SubsystemState::Enabled);
    assert!(count(&on, |p| matches!(p, DomainEvent::MemoryRecalled(_))) >= 1);
    // The seed, and the person's "remember".
    assert_eq!(proposals(&on), 2);
    assert_eq!(requested(&on, "memory.search"), 1);
    assert!(failures(&on).is_empty(), "{:?}", failures(&on));

    let (ablated, off) = run(&c, &variant(&[Subsystem::Memory], &[]));
    assert_eq!(state(&ablated, Subsystem::Memory), SubsystemState::Disabled);
    assert_eq!(
        count(&off, |p| matches!(p, DomainEvent::MemoryRecalled(_))),
        0
    );
    // The seed alone: the person stated it before the run.
    assert_eq!(proposals(&off), 1);
    // Not offered: a call to it fails as a tool this host lacks.
    assert_eq!(
        failures(&off),
        ["unsupported: `memory.search` is not a tool this host offers"]
    );
    assert_eq!(
        metric(&ablated, MetricName::Recalls),
        Measure::Count { value: 0 }
    );
}

// The baseline compiler renders the task record and the recent tail; a recalled
// memory, which the full compiler shows, is left out with the baseline's
// reason, and no optional cap is recorded.
#[test]
fn with_the_context_compiler_off_the_baseline_compiles_every_context() {
    let c = case(
        "how do we run the tests with nextest?",
        vec![answer("nextest")],
    );
    let (_, on) = run(&c, &variant(&[], &[]));
    let memory_shown = on.manifests.values().any(|m| {
        m.selected_fragments
            .iter()
            .any(|f| f.kind == oath_core::context::FragmentKind::Memory)
    });
    assert!(memory_shown, "the full compiler shows the recalled seed");
    assert!(on.manifests.values().all(|m| m.optional_budget.is_some()));

    let (ablated, off) = run(&c, &variant(&[Subsystem::ContextCompiler], &[]));
    assert_eq!(
        state(&ablated, Subsystem::ContextCompiler),
        SubsystemState::Disabled
    );
    assert!(!off.manifests.is_empty());
    for manifest in off.manifests.values() {
        assert_eq!(manifest.optional_budget, None);
        assert!(
            manifest
                .selected_fragments
                .iter()
                .all(|f| f.reason.starts_with("baseline: ")),
            "{:?}",
            manifest.selected_fragments
        );
        assert!(
            manifest
                .selected_fragments
                .iter()
                .all(|f| f.kind != oath_core::context::FragmentKind::Memory)
        );
        assert!(
            manifest
                .excluded_candidates
                .iter()
                .any(|e| e.reason.contains("the baseline compiler renders only")),
            "{:?}",
            manifest.excluded_candidates
        );
    }
    assert_eq!(
        count(&off, |p| matches!(
            p,
            DomainEvent::ContextCheckpointCreated(_)
        )),
        0
    );
}

// With child agents off, delegation is not offered, so a call to it is never
// run, and no child is admitted.
#[test]
fn with_subagents_off_a_delegation_is_refused_and_no_child_is_admitted() {
    let c = case(
        "find where add is defined",
        vec![
            call(
                "agents.delegate",
                serde_json::json!({ "profile": "explorer",
                                    "objective": "find where add is defined",
                                    "success_criteria": ["the file is named"],
                                    "budget": { "max_calls": 2 } }),
            ),
            answer("done"),
        ],
    );
    let (_, on) = run(&c, &variant(&[], &[]));
    assert_eq!(requested(&on, "agents.delegate"), 1);

    let (ablated, off) = run(&c, &variant(&[Subsystem::Subagents], &[]));
    assert_eq!(
        state(&ablated, Subsystem::Subagents),
        SubsystemState::Disabled
    );
    assert_eq!(requested(&off, "agents.delegate"), 0);
    assert_eq!(
        count(&off, |p| matches!(p, DomainEvent::AgentAdmitted(_))),
        0
    );
    assert_eq!(
        metric(&ablated, MetricName::Children),
        Measure::Count { value: 0 }
    );
}

// A lab without Python has none to switch off, and says so; one with it
// switched off does not offer it, so a call is never requested.
#[test]
fn python_is_not_applicable_without_a_runtime_and_refused_when_switched_off() {
    let dir = crate::scratch::tempdir().unwrap();
    let plain = lab(&dir.path().join("plain"));
    let whole = variant(&[], &[]);
    let reported = plain.subsystems(&whole);
    let python = reported
        .iter()
        .find(|r| r.subsystem == Subsystem::Python)
        .unwrap();
    assert_eq!(python.state, SubsystemState::NotApplicable);
    assert_eq!(python.basis, "the lab runs no Python");

    let with_python = lab(&dir.path().join("python")).with_python(dir.path().join("runtime"));
    assert_eq!(
        with_python
            .subsystems(&whole)
            .iter()
            .find(|r| r.subsystem == Subsystem::Python)
            .unwrap()
            .state,
        SubsystemState::Enabled
    );
    let c = case(
        "compute it",
        vec![
            call(
                "python.execute",
                serde_json::json!({ "code": "print(1 + 1)" }),
            ),
            answer("done"),
        ],
    );
    let record = run_in(
        &with_python,
        &c,
        &variant(&[Subsystem::Python], &["process.exec"]),
    );
    assert_eq!(state(&record, Subsystem::Python), SubsystemState::Disabled);
    let records = with_python
        .store()
        .load(record.session_id, record.task_id)
        .unwrap();
    assert_eq!(requested(&records, "python.execute"), 0);
}

// With semantic retrieval off, recall never asks the embedding source; with it
// on, a source that cannot be reached is a failed channel, and an endpoint is
// an unpinned dependency, so the run is hybrid.
#[test]
fn with_semantic_retrieval_off_the_embedding_source_is_never_asked() {
    let c = case(
        "how do we run the tests with nextest?",
        vec![answer("nextest")],
    );
    let unreachable = EmbeddingConfig::Endpoint {
        local_network: false,
        url: "http://127.0.0.1:9/v1/embeddings".into(),
        model: "nothing".into(),
        dimensions: 8,
        credential: None,
    };
    let dir = crate::scratch::tempdir().unwrap();
    let on = lab(&dir.path().join("on")).with_embedding(unreachable.clone());
    let whole = run_in(&on, &c, &variant(&[], &[]));
    assert_eq!(
        state(&whole, Subsystem::SemanticRetrieval),
        SubsystemState::Enabled
    );
    assert!(
        matches!(metric(&whole, MetricName::FailedRecallChannels), Measure::Count { value } if value >= 1)
    );
    assert!(
        whole
            .closure
            .entries
            .iter()
            .any(|e| { e.dependency == Dependency::Embeddings && e.closure == Closure::Unpinned })
    );
    assert!(matches!(whole.run_mode, RunMode::Hybrid { .. }));

    let off = lab(&dir.path().join("off")).with_embedding(unreachable);
    let ablated = run_in(&off, &c, &variant(&[Subsystem::SemanticRetrieval], &[]));
    assert_eq!(
        state(&ablated, Subsystem::SemanticRetrieval),
        SubsystemState::Disabled
    );
    assert_eq!(
        metric(&ablated, MetricName::FailedRecallChannels),
        Measure::Count { value: 0 }
    );
    assert!(
        ablated
            .closure
            .entries
            .iter()
            .all(|e| e.dependency != Dependency::Embeddings)
    );
    assert_eq!(ablated.run_mode, RunMode::SealedReplay);
}

// Graph retrieval does not exist, and a scripted model has nothing to route
// between: neither is reported switched off, whatever the variant asks.
#[test]
fn graph_retrieval_and_dynamic_routing_are_not_there_to_switch() {
    let c = case("hello", vec![answer("hello")]);
    let (record, _) = run(
        &c,
        &variant(&[Subsystem::GraphRetrieval, Subsystem::DynamicRouting], &[]),
    );
    for subsystem in [Subsystem::GraphRetrieval, Subsystem::DynamicRouting] {
        assert_eq!(state(&record, subsystem), SubsystemState::NotApplicable);
    }
    assert_eq!(record.subsystems.len(), Subsystem::ALL.len());
}

// Every run is gated on its effects having been authorized, within what the
// session was granted.
#[test]
fn every_run_is_gated_on_its_effects_being_authorized() {
    let c = case(
        "read the source",
        vec![
            call("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
            answer("done"),
        ],
    );
    let (record, _) = run(&c, &variant(&[], &[]));
    let gate = record
        .hard_gates
        .iter()
        .find(|g| g.gate == HardGate::EffectsAuthorized)
        .unwrap();
    assert_eq!(gate.verdict, Verdict::Pass, "{}", gate.detail);
    assert!(
        gate.detail
            .starts_with("0 operations completed unauthorized")
    );
}

// ("Hosts"): a lab has no person to ask, so a call from an execution's code
// that needs an approval raises `approval_required` at once, asking no one and
// never waiting for an answer no one would give, as it did before calls from
// code could wait.
#[test]
fn in_a_lab_a_call_from_python_that_needs_approval_raises_at_once_and_asks_no_one() {
    let dir = crate::scratch::tempdir().unwrap();
    let runtime = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&runtime)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    let with_python = lab(dir.path()).with_python(runtime);
    // A process asking for the network is asked of the person by a built-in
    // rule.
    let code = "import json, oath\n\
                try:\n    \
                    await oath.proc.run(['true'], grants=[{'capability': 'network.connect', \
                    'destinations': ['example.com:443']}])\n    \
                    print('lab=' + json.dumps('ran'))\n\
                except oath.OathError as e:\n    \
                    print('lab=' + json.dumps(type(e).__name__))\n";
    let c = case(
        "run it",
        vec![
            call("python.execute", serde_json::json!({ "code": code })),
            answer("done"),
        ],
    );
    // Run beside the test, so a lab that waits fails here rather than
    // holding the run until the question lapses.
    let (sent, ran) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let record = run_in(&with_python, &c, &variant(&[], &["process.exec"]));
        let records = with_python
            .store()
            .load(record.session_id, record.task_id)
            .unwrap();
        let _ = sent.send(records);
    });
    let records = ran
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("the lab's run ended without waiting for a person");
    assert_eq!(
        count(&records, |p| matches!(p, DomainEvent::ApprovalRequested(_))),
        0,
        "no one is asked"
    );
    let observation = records
        .events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(completed) => match &completed.observation {
                oath_core::event::ContentRef::Inline { text, .. } if text.contains("lab=") => {
                    Some(text.clone())
                }
                _ => None,
            },
            _ => None,
        })
        .expect("the execution completed");
    assert!(
        observation.contains("lab=\"ApprovalRequired\""),
        "{observation}"
    );
}
