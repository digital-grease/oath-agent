//! The narrow proposer: a proposal of one bounded change, checked and kept
//! whatever becomes of it; tried on the search set and then once, frozen, on
//! the sealed held-out set; promoted or rejected only by a person; and the
//! proposer itself reading only its folder of search runs, history and bounds.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::eval::{CaseSet, ProposalAuthor, ProposalDecision, VariantSurface};
use oath_core::harness::HarnessPolicy;
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_runtime::eval::mining::EvalAgent;
use oath_runtime::eval::proposer::{self, Shown, Trial};
use oath_runtime::eval::{
    EvalError, Experiments, ExportDirectory, ExportPurpose, PromotionTargets, promote,
};
use oath_runtime::harness::{HARNESS_FILE, HarnessDirectories};
use oath_runtime::profiles::ProfileDirectories;
use oath_store::eval::RunQuery;
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSetup, CriticalContext, EvalCase, Fixture, HarnessVariant,
    ModelFixture, Oracle, Timing,
};
use oath_telemetry::experiment::{Hypothesis, Proposal, ProposedChange};

const INSPECT: &str = r#"{"path":"src/lib.rs"}"#;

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
        granted_capabilities: vec!["filesystem.read".into()],
        system_policy: None,
        disabled: BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    }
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

fn experiments(dir: &Path) -> Experiments {
    Experiments::new(
        ExportDirectory::open(dir, ExportPurpose::UserRequested)
            .unwrap()
            .with_clock(clock()),
        Timing::Synthetic,
    )
}

fn search() -> Vec<EvalCase> {
    vec![
        case("first", CaseSet::Search),
        case("second", CaseSet::Search),
    ]
}

fn held_out() -> Vec<EvalCase> {
    vec![case("sealed", CaseSet::HeldOut)]
}

/// A proposal to cut the optional budget, citing `evidence`.
fn smaller_budget(evidence: &str, share_millionths: u32) -> Proposal {
    let mut context = HarnessPolicy::BUILTIN.context;
    context.optional_cap_tokens = 6_000;
    context.optional_share =
        oath_core::harness::Fraction::from_millionths(share_millionths).unwrap();
    Proposal {
        observed_failure: "contexts carry more optional material than the answer needs".into(),
        hypothesis: Hypothesis {
            failure_trace_refs: vec![evidence.to_owned()],
            mechanism: "a smaller optional budget drops the tail of rarely used material".into(),
            proposed_change: "cap optional fragments at 6,000 tokens".into(),
            expected_improvement: "context waste falls".into(),
            possible_regressions: vec!["critical context recall".into()],
            falsifiers: vec!["a critical item is not delivered".into()],
        },
        change: ProposedChange::ContextBudget { context },
        cases: Vec::new(),
    }
}

fn shown(runs: &[&str]) -> Shown {
    Shown {
        runs: runs.iter().map(|r| (*r).to_owned()).collect(),
        cases: search().iter().map(|c| c.id.clone()).collect(),
    }
}

// A proposal holding its discipline is tried on the search set and then once,
// frozen, on the sealed held-out set; it waits for the person, who promotes it
// into their own harness file.
#[test]
fn a_proposal_is_tried_on_both_sets_and_only_a_person_promotes_it() {
    let dir = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let (search, held_out, shown) = (search(), held_out(), shown(&["eval-run_seen"]));
    let trial = Trial {
        experiments: &experiments,
        baseline: &baseline(),
        search: &search,
        held_out: &held_out,
        shown: &shown,
        seed: 9,
        by: LOCAL_USER,
    };
    let outcome = block_on(proposer::submit(
        &trial,
        &smaller_budget("eval-run_seen", 500_000),
        ProposalAuthor::Person,
        0,
    ))
    .unwrap();
    assert_eq!(outcome.refused, None);
    let report = outcome.report.unwrap();
    assert_eq!(report.surface, VariantSurface::ContextBudget);
    assert_eq!(
        report.phases.len(),
        2,
        "search, then the frozen held-out run"
    );
    assert_eq!(outcome.held_out_runs, 1);
    let experiment = outcome.entry.experiment_id.clone().unwrap();
    assert_eq!(report.experiment_id.as_str(), experiment);
    let recorded = experiments.exports().index().proposals(None).unwrap();
    assert_eq!(recorded, vec![(outcome.entry.clone(), None)]);
    assert_eq!(
        proposer::load(experiments.exports(), &outcome.entry.proposal_id).unwrap(),
        smaller_budget("eval-run_seen", 500_000)
    );

    let targets = PromotionTargets {
        harness: HarnessDirectories {
            system: None,
            user: Some(config.path().join(HARNESS_FILE)),
        },
        profiles: ProfileDirectories::none(),
    };
    promote(
        experiments.exports(),
        &report.experiment_id,
        &targets,
        None,
        LOCAL_USER,
        clock().now(),
    )
    .unwrap();
    assert_eq!(
        oath_runtime::harness::load(&targets.harness)
            .policy
            .context
            .optional_cap_tokens,
        6_000
    );
    // Promoted: the person's already, never rejected after.
    let rejected = proposer::reject(
        experiments.exports(),
        &outcome.entry.proposal_id,
        "changed my mind",
        LOCAL_USER,
    );
    assert!(matches!(rejected, Err(EvalError::Case(_))), "{rejected:?}");
}

// Invalid output fails closed, and a proposal set aside stays in the history
// with its reason, so the next proposer can tell a disproven hypothesis from a
// broken one.
#[test]
fn a_proposal_out_of_bounds_or_unfounded_is_refused_and_kept_with_why() {
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let (search, held_out, shown) = (search(), held_out(), shown(&["eval-run_seen"]));
    let trial = Trial {
        experiments: &experiments,
        baseline: &baseline(),
        search: &search,
        held_out: &held_out,
        shown: &shown,
        seed: 9,
        by: LOCAL_USER,
    };
    let out_of_bounds = block_on(proposer::submit(
        &trial,
        &smaller_budget("eval-run_seen", 950_000),
        ProposalAuthor::Proposer,
        40,
    ))
    .unwrap();
    assert!(
        out_of_bounds
            .refused
            .as_deref()
            .is_some_and(|why| why.contains("context.optional_share")),
        "{out_of_bounds:?}"
    );
    let unfounded = block_on(proposer::submit(
        &trial,
        &smaller_budget("eval-run_invented", 500_000),
        ProposalAuthor::Proposer,
        0,
    ))
    .unwrap();
    assert!(
        unfounded
            .refused
            .as_deref()
            .is_some_and(|why| why.contains("not a run it was shown"))
    );
    let mut no_falsifier = smaller_budget("eval-run_seen", 400_000);
    no_falsifier.hypothesis.falsifiers.clear();
    let unfalsifiable = block_on(proposer::submit(
        &trial,
        &no_falsifier,
        ProposalAuthor::Proposer,
        0,
    ))
    .unwrap();
    assert!(unfalsifiable.refused.is_some());

    // The same proposal made again is refused before anything runs, naming the
    // first, and nothing is kept twice.
    let again = block_on(proposer::submit(
        &trial,
        &smaller_budget("eval-run_invented", 500_000),
        ProposalAuthor::Proposer,
        0,
    ));
    assert!(
        matches!(&again, Err(EvalError::Case(why))
            if why.contains("made before") && why.contains(&unfounded.entry.proposal_id)),
        "{again:?}"
    );

    let kept = experiments.exports().index().proposals(None).unwrap();
    assert_eq!(kept.len(), 3);
    for (entry, decision) in &kept {
        assert_eq!(entry.experiment_id, None, "nothing was tried");
        assert_eq!(
            decision.as_ref().unwrap().decision,
            ProposalDecision::Refused
        );
    }
    // No experiment ran, so nothing was exposed.
    assert!(
        experiments
            .exports()
            .index()
            .experiments(None, None)
            .unwrap()
            .is_empty()
    );
}

// The proposer reads its folder alone: the policy and its bounds, the search
// cases, their runs and the history, never the held-out set; what it proposes
// is tried as any proposal is, and what it cost is counted.
#[test]
fn the_proposer_reads_only_its_folder_and_its_proposal_is_tried() {
    let dir = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let (search, held_out) = (search(), held_out());
    // Evidence to read: one experiment's search runs.
    let earlier = baseline().without(oath_core::eval::Subsystem::Memory, "no-memory");
    let manifest = experiments
        .plan(&oath_runtime::eval::ExperimentPlan {
            baseline: baseline(),
            candidate: earlier,
            hypothesis: None,
            search: &search,
            held_out: &[],
            repetitions: 1,
            seed: 2,
            ceiling_micros: None,
        })
        .unwrap();
    block_on(
        experiments.run(
            &manifest,
            &search,
            &oath_telemetry::trace::TraceAccess::new(LOCAL_USER)
                .at(oath_telemetry::redaction::TraceVisibility::Full),
        ),
    )
    .unwrap();
    let evidence = experiments
        .exports()
        .index()
        .runs(
            &RunQuery {
                case_id: Some("first".into()),
                variant: None,
                verdict: None,
                limit: Some(1),
            },
            &BTreeSet::new(),
        )
        .unwrap()[0]
        .run_id
        .clone();

    let answer = serde_json::to_string(&smaller_budget(&evidence, 500_000)).unwrap();
    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
            { "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
              "arguments": "{\"path\":\"policy.txt\"}" } ] },
        { "kind": "RESPOND", "items": [ { "kind": "ASSISTANT_TEXT", "text": answer } ] },
    ]});
    let agent = EvalAgent {
        source: oath_runtime::ModelSource::Scripted {
            script: script.to_string(),
        },
        policy: oath_runtime::policy_files::PolicyDirectories::none(),
        resolver: None,
        bound_micros: 0,
        left_micros: None,
    };
    let none = Shown::default();
    let outcome = block_on(proposer::propose(
        &Trial {
            experiments: &experiments,
            baseline: &baseline(),
            search: &search,
            held_out: &held_out,
            shown: &none,
            seed: 4,
            by: LOCAL_USER,
        },
        &agent,
        &oath_runtime::profiles::builtin_definitions(),
        &HarnessPolicy::BUILTIN,
        clock(),
    ))
    .unwrap();
    assert_eq!(outcome.refused, None, "{outcome:?}");
    assert_eq!(outcome.entry.author, ProposalAuthor::Proposer);
    assert!(outcome.report.is_some());

    // Its folder: the policy, profiles, search cases, runs and history; no
    // held-out case anywhere in it.
    let lab = std::fs::read_dir(dir.path().join("proposer"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let workspace = lab.join("workspace");
    for file in [
        "policy.txt",
        "profiles.txt",
        "cases/first.txt",
        "cases/second.txt",
    ] {
        assert!(workspace.join(file).exists(), "{file}");
    }
    assert!(workspace.join(format!("runs/{evidence}.txt")).exists());
    assert!(!workspace.join("cases/sealed.txt").exists());
    let everything = walk(&workspace);
    assert!(
        !everything.contains("sealed"),
        "no held-out material is shown"
    );
    let policy = std::fs::read_to_string(workspace.join("policy.txt")).unwrap();
    assert!(
        policy.contains("context.optional_share = 0.5  (0.1 to 0.9)"),
        "{policy}"
    );
}

fn walk(dir: &Path) -> String {
    let mut out = String::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.push_str(&walk(&path));
        } else {
            out.push_str(&path.display().to_string());
            out.push_str(&std::fs::read_to_string(&path).unwrap_or_default());
        }
    }
    out
}

fn root_version(version: u32, instructions: &str) -> oath_core::agent::ProfileDefinition {
    let mut root = oath_runtime::profiles::builtin_definitions()
        .into_iter()
        .find(|p| p.name == "root")
        .unwrap();
    root.version = version;
    root.instructions = instructions.to_owned();
    root
}

fn profile_proposal(profile: oath_core::agent::ProfileDefinition) -> Proposal {
    Proposal {
        observed_failure: "files are read again for what was already read".into(),
        hypothesis: Hypothesis {
            failure_trace_refs: vec!["eval-run_seen".into()],
            mechanism: "a standing rule to reuse what was read prevents rereading".into(),
            proposed_change: "give the root a working rule".into(),
            expected_improvement: "tool calls fall".into(),
            possible_regressions: Vec::new(),
            falsifiers: vec!["tool calls do not fall".into()],
        },
        change: ProposedChange::Profile { profile },
        cases: Vec::new(),
    }
}

// A proposed profile is kept as its file would read back, so the version
// adopted is the version tried; and it is promoted only while the version its
// experiment measured against is still the one in effect, since a person's
// later adoption makes the experiment's comparison one with something they no
// longer run.
#[test]
fn a_profile_is_promoted_as_tried_and_only_while_its_baseline_runs() {
    let dir = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let experiments = experiments(dir.path());
    let (search, held_out, shown) = (search(), held_out(), shown(&["eval-run_seen"]));
    let trial = Trial {
        experiments: &experiments,
        baseline: &baseline(),
        search: &search,
        held_out: &held_out,
        shown: &shown,
        seed: 9,
        by: LOCAL_USER,
    };
    let untidy = root_version(2, "\n  Read a file once; reuse what you read.  \n\n");
    let outcome = block_on(proposer::submit(
        &trial,
        &profile_proposal(untidy),
        ProposalAuthor::Person,
        0,
    ))
    .unwrap();
    let report = outcome.report.expect("tried");
    let tidy = root_version(2, "Read a file once; reuse what you read.");
    let kept = proposer::load(experiments.exports(), &outcome.entry.proposal_id).unwrap();
    assert_eq!(
        kept.change,
        ProposedChange::Profile {
            profile: tidy.clone()
        }
    );

    let targets = PromotionTargets {
        harness: oath_runtime::harness::HarnessDirectories::none(),
        profiles: ProfileDirectories {
            system: None,
            user: Some(config.path().join("profiles")),
            project: false,
        },
    };
    // Meanwhile the person adopted a root of their own.
    oath_runtime::profiles::adopt(
        &targets.profiles,
        &root_version(3, "Answer in one sentence."),
        None,
    )
    .unwrap();
    let refused = promote(
        experiments.exports(),
        &report.experiment_id,
        &targets,
        None,
        LOCAL_USER,
        clock().now(),
    );
    assert!(
        matches!(&refused, Err(EvalError::Case(why)) if why.contains("not the experiment's baseline")),
        "{refused:?}"
    );

    // Back on the version measured against, it is promoted as tried.
    std::fs::remove_dir_all(config.path().join("profiles")).unwrap();
    let promoted = promote(
        experiments.exports(),
        &report.experiment_id,
        &targets,
        None,
        LOCAL_USER,
        clock().now(),
    )
    .unwrap();
    assert_eq!(promoted[0].0.version, 2);
    let adopted = oath_runtime::profiles::Profiles::load(&targets.profiles, None::<&Path>);
    assert_eq!(adopted.get("root").unwrap().definition, tidy);
}
