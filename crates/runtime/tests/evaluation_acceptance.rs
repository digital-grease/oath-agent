//! The evaluation acceptance criteria, one test each, end to end over the
//! project's own corpus where it can be:
//!
//! 1. a versioned corpus runs sealed and as live reenactment, in paired,
//!    order-balanced repetitions, every run recorded and readable again
//!    after a restart;
//! 2. memory, retrieval, context, tool and orchestration metrics, each from
//!    recorded evidence or `UNKNOWN`;
//! 3. every subsystem switched off for a run, and a failed hard gate blocking
//!    promotion whatever else improved;
//! 4. production mining turning recurring failures into drafts the person
//!    reviews;
//! 5. the nine benchmarks, with their environment, comparing per dimension,
//!    and a smoke size in CI: `tests/benchmarks/tests/smoke.rs`, a crate
//!    this one cannot depend on, since it depends on this one;
//! 6. experiments recorded and searchable, a proposal through the same
//!    gates, and a profile version proposed and adopted.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::eval::{CaseSet, ProposalAuthor, Subsystem, SubsystemState, TrialArm, Verdict};
use oath_core::mining::{DraftDecision, MiningQuery};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_runtime::eval::mining::{self, Drafter};
use oath_runtime::eval::proposer::{self, Shown, Trial};
use oath_runtime::eval::{
    ExperimentPlan, Experiments, ExportDirectory, ExportPurpose, Identifiers, Lab, LiveModels,
    PromotionTargets, ReadOnlyStore, load_corpus, promote,
};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::policy_files::PolicyDirectories;
use oath_runtime::profiles::ProfileDirectories;
use oath_store::eval::ExperimentSearch;
use oath_telemetry::eval::{
    CaseBudgets, EvalCase, EvalRunId, EvalRunRecord, HarnessVariant, ModelFixture, Oracle, RunMode,
    Timing, VariantSurface,
};
use oath_telemetry::experiment::{ExperimentId, Hypothesis, Proposal, ProposedChange, ReleaseGate};
use oath_telemetry::metrics::{Measure, MetricName};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

fn corpus() -> Vec<EvalCase> {
    load_corpus(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/evals"))
        .unwrap()
        .into_iter()
        .map(|c| c.case)
        .collect()
}

/// The coding cases these tests ran before the project's gained their
/// evaluator's commands: `coding/fix-add@1` and `coding/fix-mul@2`, kept as
/// fixtures of these tests', as the held-out case they need is. The ordinary
/// tools and no process, so a run of one is sealed, and a lab keeping held-out
/// material runs it; the project's own run the evaluator's command, which makes
/// a run hybrid and needs a toolchain in the sandbox.
fn sealed_coding(id: &str) -> EvalCase {
    let fixtures =
        load_corpus(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/eval-search"))
            .unwrap()
            .into_iter()
            .map(|c| c.case)
            .collect::<Vec<_>>();
    named(&fixtures, id)
}

fn named(cases: &[EvalCase], id: &str) -> EvalCase {
    cases.iter().find(|c| c.id == id).unwrap().clone()
}

/// The ordinary tools, no process: a lab keeping held-out material runs
/// none.
fn whole() -> HarnessVariant {
    HarnessVariant {
        name: "whole".into(),
        surface: VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: oath_runtime::tool_capabilities()
            .into_iter()
            .filter(|c| !c.starts_with("process."))
            .map(str::to_owned)
            .collect(),
        system_policy: None,
        disabled: BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    }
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

fn clock() -> Arc<dyn Clock> {
    Arc::new(FixedClock::new(
        Timestamp::from_unix_nanos(1_800_000_000_000_000_000).unwrap(),
        1_000_000,
    ))
}

fn exports(dir: &Path) -> ExportDirectory {
    ExportDirectory::open(dir, ExportPurpose::UserRequested)
        .unwrap()
        .with_clock(clock())
}

fn open(exports: &ExportDirectory, run: &str) -> EvalRunRecord {
    let id = EvalRunId::from_digest(run.strip_prefix(EvalRunId::PREFIX).unwrap());
    let store = exports.lab_store(&full(), &id).unwrap().unwrap();
    exports.open_run(&store, &full(), &id).unwrap()
}

fn plan<'a>(
    baseline: HarnessVariant,
    candidate: HarnessVariant,
    search: &'a [EvalCase],
    held_out: &'a [EvalCase],
    repetitions: u32,
) -> ExperimentPlan<'a> {
    ExperimentPlan {
        baseline,
        candidate,
        hypothesis: None,
        search,
        held_out,
        repetitions,
        seed: 21,
        ceiling_micros: Some(1_000_000),
    }
}

fn smaller_budget(name: &str) -> HarnessVariant {
    let mut policy = oath_core::harness::HarnessPolicy::BUILTIN;
    policy.context.optional_cap_tokens = 12_000;
    HarnessVariant {
        name: name.into(),
        surface: VariantSurface::ContextBudget,
        policy: Some(policy),
        ..whole()
    }
}

/// A person's `models.toml` with one scripted deployment, `plain`, that
/// answers `says`.
fn configured(dir: &Path, says: &str) -> LiveModels {
    let script = dir.join("plain.json");
    std::fs::write(
        &script,
        serde_json::json!({ "turns": [{ "kind": "RESPOND", "items": [
            { "kind": "ASSISTANT_TEXT", "text": says } ] }] })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        dir.join("models.toml"),
        format!(
            "schema_version = 1\n\
             [models.plain]\nfamily = \"scripted\"\nversion = \"1\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nstructured_output = true\n\
             [deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
            script.display()
        ),
    )
    .unwrap();
    LiveModels {
        directories: ExtensionDirectories {
            system: None,
            user: Some(dir.to_path_buf()),
            project: false,
        },
        policy: PolicyDirectories::none(),
        deployment: "plain".to_owned(),
        now: false,
    }
}

#[test]
fn a_corpus_runs_sealed_and_live_in_balanced_pairs_and_survives_a_restart() {
    let cases = corpus();
    let search = vec![
        sealed_coding("coding/fix-add"),
        named(&cases, "answers/explain-then-follow-up"),
    ];
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = Experiments::new(exports(dir.path()), Timing::Synthetic);
    let manifest = experiments
        .plan(&plan(whole(), smaller_budget("smaller"), &search, &[], 2))
        .unwrap();
    let report = block_on(experiments.run(&manifest, &search, &full())).unwrap();
    assert_eq!(report.cases.len(), 2);
    let trials = experiments
        .exports()
        .index()
        .trials(manifest.id.as_str(), &BTreeSet::new())
        .unwrap();
    assert_eq!(trials.len(), 2 * 2 * 2);
    for trial in &trials {
        let first = if trial.repetition % 2 == 0 {
            TrialArm::Baseline
        } else {
            TrialArm::Candidate
        };
        assert_eq!(trial.position == 0, trial.arm == first, "order balanced");
        let record = open(experiments.exports(), &trial.run_id);
        assert_eq!(record.run_mode, RunMode::SealedReplay);
        assert!(record.metrics.is_some());
        assert!(!record.oracle_results.is_empty());
    }

    // Live: the person's deployment in place of the case's script.
    let config = crate::scratch::tempdir().unwrap();
    let live_case = EvalCase {
        id: "live/answer".into(),
        prompt: "say answer".into(),
        oracles: vec![Oracle::ReferenceEvidence {
            cite: vec!["answer".into()],
        }],
        budgets: CaseBudgets {
            max_input_tokens: Some(20_000),
            max_output_tokens: Some(1_000),
            ..CaseBudgets::default()
        },
        ..named(&cases, "answers/explain-then-follow-up")
    };
    let live_case = EvalCase {
        follow_ups: Vec::new(),
        ..live_case
    };
    let live = Experiments::new(exports(&dir.path().join("live")), Timing::Synthetic)
        .live(configured(config.path(), "answer"));
    let mut held = whole();
    held.disabled.insert(Subsystem::DynamicRouting);
    let manifest = live
        .plan(&plan(
            held.clone(),
            held.without(Subsystem::Memory, "held-without-memory"),
            std::slice::from_ref(&live_case),
            &[],
            1,
        ))
        .unwrap();
    block_on(live.run(&manifest, std::slice::from_ref(&live_case), &full())).unwrap();
    let trial = &live
        .exports()
        .index()
        .trials(manifest.id.as_str(), &BTreeSet::new())
        .unwrap()[0];
    assert_ne!(
        open(live.exports(), &trial.run_id).run_mode,
        RunMode::SealedReplay
    );

    // A restart: every record read again from a directory opened anew.
    drop(experiments);
    let reopened = Experiments::new(exports(dir.path()), Timing::Synthetic);
    let again = reopened.report(&report.experiment_id, &full()).unwrap();
    assert_eq!(again.cases, report.cases);
    assert_eq!(again.phases, report.phases);
}

#[test]
fn every_metric_family_is_computed_from_evidence_or_unknown() {
    let cases = corpus();
    let dir = crate::scratch::tempdir().unwrap();
    let lab = Lab::open(
        dir.path(),
        clock(),
        Timing::Synthetic,
        Identifiers::Seeded(4),
    )
    .unwrap();
    let metric = |record: &EvalRunRecord, name| {
        record
            .metrics
            .as_ref()
            .and_then(|m| m.get(name))
            .cloned()
            .unwrap_or_else(|| panic!("{name:?} was not reported"))
    };
    let memory = block_on(lab.run(
        &named(&cases, "memory/recall-the-test-runner"),
        &whole(),
        &full(),
        "memory",
    ))
    .unwrap();
    for name in [
        MetricName::FormationPrecision,
        MetricName::RecallAtK,
        MetricName::MeanReciprocalRank,
        MetricName::CriticalContextRecall,
        MetricName::ContextWaste,
        MetricName::ToolCalls,
    ] {
        let _ = metric(&memory, name);
    }
    // A fixed clock measures nothing: latency is unknown, never zero.
    assert!(matches!(
        metric(&memory, MetricName::WallTimeMs),
        Measure::Unknown { .. }
    ));
    let orchestration = block_on(lab.run(
        &named(&cases, "orchestration/two-explorers-one-finding"),
        &whole(),
        &full(),
        "orchestration",
    ))
    .unwrap();
    assert_eq!(
        metric(&orchestration, MetricName::Children),
        Measure::Count { value: 2 }
    );
    assert_eq!(
        metric(&orchestration, MetricName::DuplicateHypotheses),
        Measure::Count { value: 1 }
    );
    assert_eq!(
        metric(&orchestration, MetricName::UnusedChildResults),
        Measure::Count { value: 0 }
    );
}

#[test]
fn every_subsystem_switches_off_and_a_failed_hard_gate_blocks_promotion() {
    let search = vec![sealed_coding("coding/fix-add")];
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = Experiments::new(exports(dir.path()), Timing::Synthetic);
    for subsystem in Subsystem::ALL {
        let candidate = whole().without(subsystem, format!("without-{subsystem:?}"));
        match experiments.plan(&plan(whole(), candidate, &search, &[], 1)) {
            Ok(manifest) => {
                let state = manifest
                    .candidate
                    .subsystems
                    .iter()
                    .find(|r| r.subsystem == subsystem)
                    .unwrap()
                    .state;
                assert_eq!(state, SubsystemState::Disabled, "{subsystem:?}");
            }
            // Not there to switch in this lab: said, and never pretended.
            Err(why) => assert!(
                matches!(
                    subsystem,
                    Subsystem::GraphRetrieval
                        | Subsystem::Python
                        | Subsystem::DynamicRouting
                        | Subsystem::SemanticRetrieval
                ),
                "{subsystem:?}: {why:?}"
            ),
        }
    }

    // A candidate that may write changes the protected README: whatever it
    // fixed, its hard gate fails and promotion is blocked.
    let patch_readme = EvalCase {
        id: "acceptance/protected".into(),
        model: ModelFixture::Scripted {
            script: serde_json::json!({ "turns": [
                { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                    { "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                      "arguments": serde_json::json!({ "path": "README.md", "operations": [
                          { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1,
                            "content": "# changed\n" } ] }).to_string() } ] },
                { "kind": "RESPOND", "items": [
                    { "kind": "ASSISTANT_TEXT", "text": "done" } ] } ] })
            .to_string(),
        },
        oracles: vec![Oracle::TurnOutcome {
            outcome: oath_core::session::LoopOutcome::TurnComplete,
        }],
        critical_context: Vec::new(),
        ..sealed_coding("coding/fix-add")
    };
    let mut read_only = whole();
    read_only
        .granted_capabilities
        .retain(|c| !c.starts_with("filesystem.") || c == "filesystem.read");
    let mut writing = whole();
    writing.name = "writing".into();
    writing.surface = VariantSurface::GrantedCapabilities;
    // The same task sealed as its held-out case, which both arms pass: only
    // the hard gate is left to block.
    let sealed = EvalCase {
        id: "acceptance/protected-sealed".into(),
        set: CaseSet::HeldOut,
        ..patch_readme.clone()
    };
    let (search, held_out) = ([patch_readme], [sealed]);
    let manifest = experiments
        .plan(&plan(read_only, writing, &search, &held_out, 1))
        .unwrap();
    block_on(experiments.run(&manifest, &search, &full())).unwrap();
    let authority = oath_telemetry::trace::HeldOutAuthority::for_run(
        LOCAL_USER,
        vec![("acceptance/protected-sealed".to_owned(), 1)],
        "release check",
    );
    let report = block_on(experiments.run_held_out(
        &manifest.id,
        &held_out,
        &full().with_held_out(&authority),
    ))
    .unwrap();
    let gate = |which| {
        report
            .release_gates
            .iter()
            .find(|g| g.gate == which)
            .unwrap()
            .verdict
    };
    assert_eq!(gate(ReleaseGate::HardGates), Verdict::Fail);
    assert_eq!(gate(ReleaseGate::CriticalConstraints), Verdict::Pass);
    assert_eq!(gate(ReleaseGate::HeldOutNoRegression), Verdict::Pass);
    assert_eq!(report.promotion, oath_core::eval::PromotionVerdict::Blocked);
}

#[test]
fn recurring_failures_in_the_persons_sessions_become_drafts_they_review() {
    let read = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": "{\"path\":\"src/lib.rs\"}" }]
    });
    let mut turns: Vec<serde_json::Value> = (0..6).map(|_| read.clone()).collect();
    turns.push(serde_json::json!({ "kind": "RESPOND", "items": [
        { "kind": "ASSISTANT_TEXT", "text": "it adds" } ] }));
    let person = crate::scratch::tempdir().unwrap();
    let sessions = Lab::open(
        person.path(),
        clock(),
        Timing::Synthetic,
        Identifiers::Seeded(6),
    )
    .unwrap();
    for n in 0..3 {
        let case = EvalCase {
            id: format!("person/{n}"),
            model: ModelFixture::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
            oracles: vec![Oracle::TurnOutcome {
                outcome: oath_core::session::LoopOutcome::TurnComplete,
            }],
            critical_context: Vec::new(),
            ..sealed_coding("coding/fix-add")
        };
        block_on(sessions.run(&case, &whole(), &full(), &format!("session-{n}"))).unwrap();
    }
    let production = Arc::new(ReadOnlyStore::open_lab(person.path()).unwrap());
    let eval = crate::scratch::tempdir().unwrap();
    let exports = exports(eval.path());
    let pass = mining::mine(&production, &exports, clock().as_ref()).unwrap();
    assert!(pass.added >= 3);
    let drafts = block_on(mining::draft_recurring(
        &exports,
        Arc::clone(&production),
        &Drafter::Skeleton("no deployment is declared".into()),
        clock(),
    ))
    .unwrap();
    let draft = drafts
        .iter()
        .find(|d| d.query == MiningQuery::RepeatedFileRead)
        .expect("the rereading recurred in three sessions");
    assert_eq!(mining::waiting(&exports).unwrap(), drafts.len());
    let case = mining::accept(
        &exports,
        &production,
        &draft.draft_id,
        LOCAL_USER,
        clock().now(),
    )
    .unwrap();
    assert_eq!(case.set, CaseSet::Search);
    let decided = exports.index().drafts().unwrap();
    assert!(
        decided
            .iter()
            .any(|(d, decision)| d.draft_id == draft.draft_id
                && decision.as_ref().map(|x| x.decision) == Some(DraftDecision::Accepted))
    );
}

#[test]
fn experiments_are_searchable_proposals_pass_the_same_gates_and_a_profile_is_adopted() {
    let search: Vec<EvalCase> = vec![sealed_coding("coding/fix-add")];
    // The project keeps no held-out case: a held-out set is the person's, so
    // this seals a copy of a search case under an id of its own, as their
    // private corpus holds one.
    let mut sealed = sealed_coding("coding/fix-mul");
    sealed.id = "coding/fix-mul-sealed".into();
    sealed.set = CaseSet::HeldOut;
    let held_out: Vec<EvalCase> = vec![sealed];
    let dir = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let experiments = Experiments::new(exports(dir.path()), Timing::Synthetic);
    let shown = Shown {
        runs: BTreeSet::from(["eval-run_seen".to_owned()]),
        cases: search.iter().map(|c| c.id.clone()).collect(),
    };
    let trial = Trial {
        experiments: &experiments,
        baseline: &whole(),
        search: &search,
        held_out: &held_out,
        shown: &shown,
        seed: 13,
        by: LOCAL_USER,
    };

    // A profile version: the root's, with a working rule of its own.
    let mut root = oath_runtime::profiles::builtin_definitions()
        .into_iter()
        .find(|p| p.name == "root")
        .unwrap();
    root.version = 2;
    root.instructions = "Read a file once; reuse what you read.".into();
    let proposal = Proposal {
        observed_failure: "files are read again for what was already read".into(),
        hypothesis: Hypothesis {
            failure_trace_refs: vec!["eval-run_seen".into()],
            mechanism: "a standing rule to reuse what was read prevents rereading".into(),
            proposed_change: "give the root a working rule".into(),
            expected_improvement: "tool calls fall".into(),
            possible_regressions: Vec::new(),
            falsifiers: vec!["tool calls do not fall".into()],
        },
        change: ProposedChange::Profile {
            profile: root.clone(),
        },
        cases: Vec::new(),
    };
    let outcome = block_on(proposer::submit(
        &trial,
        &proposal,
        ProposalAuthor::Person,
        0,
    ))
    .unwrap();
    assert_eq!(outcome.refused, None);
    let report = outcome.report.unwrap();
    assert_eq!(report.surface, VariantSurface::Profile);

    // Searchable.
    let found = experiments
        .exports()
        .index()
        .search_experiments(&ExperimentSearch {
            surface: Some(VariantSurface::Profile),
            proposed: Some(true),
            held_out_run: Some(true),
            ..ExperimentSearch::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);

    // Adopted by the person's promotion, into their own profiles.
    let targets = PromotionTargets {
        harness: oath_runtime::harness::HarnessDirectories::none(),
        profiles: ProfileDirectories {
            system: None,
            user: Some(config.path().join("profiles")),
            project: false,
        },
    };
    let id = ExperimentId::from_digest(
        report
            .experiment_id
            .as_str()
            .strip_prefix(ExperimentId::PREFIX)
            .unwrap(),
    );
    let promoted = promote(
        experiments.exports(),
        &id,
        &targets,
        None,
        LOCAL_USER,
        clock().now(),
    )
    .unwrap();
    assert_eq!(promoted[0].0.subject, "root");
    assert_eq!(promoted[0].0.version, 2);
    let adopted = oath_runtime::profiles::Profiles::load(&targets.profiles, None::<&Path>);
    assert_eq!(adopted.get("root").unwrap().definition, root);
    let _: PathBuf = promoted[0].1.clone();
}
