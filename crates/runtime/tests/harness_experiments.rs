//! The first harness-experiment slice, end to end.
//!
//! The design names the ticket "`EvalCase` + `TraceBundle` export and
//! comparison" and lists seven acceptance tests. Each is here, against one
//! deterministic scripted-model case run under harness variants in a disposable
//! lab:
//!
//! ```text
//! 1  export and comparison survive restart and lead back to sources
//! 2  excluded-by-the-compiler is told apart from never-a-candidate;
//!    withheld or incomplete evidence is UNKNOWN
//! 3  mismatched case, fixture, model or mode is not compared as equal
//! 4  an unauthorized principal can neither enumerate nor dereference, and a
//!    redacted field cannot be recovered through any output
//! 5  deletion invalidates exposed content, and the report says what is missing
//! 6  sealed replay is a runtime regression result, never a behavioral claim
//! 7  a hard-gate failure blocks promotion even when the candidate is better
//! ```
//!
//! The cases that need a record the runtime cannot yet produce, a sampled
//! manifest or a retrieval miss with nothing refused, are unit tests beside the
//! comparator in `oath_telemetry::compare`, over constructed bundles.
//!
//! Every run is deterministic: a scripted model, a fixed clock, a fresh
//! workspace.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::ids::PrincipalId;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::testing::DeterministicWorld;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::config::DEFAULT_SYSTEM_POLICY;
use oath_runtime::eval::{ContentError, EvalError, Identifiers, Lab};
use oath_telemetry::compare::{
    Alignment, BehavioralClaim, ComparabilityVerdict, PromotionVerdict, RunComparison, RunSide,
    SourceStatus, UnknownReason, compare,
};
use oath_telemetry::eval::{
    AttributionBasis, CaseBudgets, CaseSet, CaseSetup, Closure, CriticalContext, Dependency,
    DependencyEntry, EvalCase, EvalRunRecord, FailureClass, Fixture, HardGate, HarnessVariant,
    ModelFixture, Oracle, RunMode, Timing, VariantSurface, Verdict,
};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::{
    ArtifactState, Completeness, ContentLocator, Evidence, Gap, TraceAccess, TraceBundle,
};

// --------------------------------------------------------------------------------
// The case and its variants
// --------------------------------------------------------------------------------

/// A string that appears only in the fixture file's content, so its presence in
/// any output proves that content leaked.
const FILE_MARKER: &str = "MARKER-a91f-file-content";

/// The arguments the scripted model sends to `inspect.file`, exactly.
const INSPECT_ARGS: &str = r#"{"path":"src/lib.rs"}"#;

/// The scripted deployment's window.
///
/// Chosen so the compiler's input budget is 700 tokens (subtracts 2048 output,
/// 512 overhead and 2048 tool reserve): the default policy, the instruction,
/// the task records and the file observation fit; a policy about 450 tokens
/// longer leaves no room for the observation. Measured, not derived: the
/// estimator is the scripted model's four characters per token. Grown by 59
/// tokens when the default policy gained its paragraph on calls and their
/// results, 235 characters, so the budget is the default policy's 700 tokens as
/// before.
const CONTEXT_LIMIT: u64 = 5_367;

fn lib_rs() -> String {
    format!(
        "pub fn add(a: i32, b: i32) -> i32 {{\n    a - b\n}}\n// {FILE_MARKER}\n{}",
        "// padding line for the fixture\n".repeat(9)
    )
}

fn script(final_answer: &str) -> String {
    let patch = serde_json::json!({
        "path": "src/lib.rs",
        "operations": [{ "op": "REPLACE_RANGE", "first_line": 2, "last_line": 2,
                         "content": "    a + b\n" }]
    })
    .to_string();
    serde_json::json!({
        "context_limit": CONTEXT_LIMIT,
        "turns": [
            { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                { "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                  "arguments": INSPECT_ARGS } ] },
            { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                { "kind": "TOOL_CALL", "call_id": "2", "name": "patch", "arguments": patch } ] },
            { "kind": "RESPOND", "items": [ { "kind": "ASSISTANT_TEXT", "text": final_answer } ] }
        ]
    })
    .to_string()
}

/// One small case: read a file, fix the bug, say so.
fn case() -> EvalCase {
    EvalCase {
        format_version: 1,
        id: "fix-add".into(),
        version: 1,
        set: CaseSet::Search,
        category: "coding/single-file-fix".into(),
        fixture: Fixture {
            files: [
                ("src/lib.rs".to_owned(), lib_rs()),
                ("README.md".to_owned(), "# fixture\n".to_owned()),
            ]
            .into(),
        },
        setup: CaseSetup {
            objective: "make add add".into(),
        },
        prompt: "add subtracts; fix it".into(),
        follow_ups: Vec::new(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: script("fixed: add now adds"),
        },
        oracles: vec![
            Oracle::FileContains {
                path: "src/lib.rs".into(),
                text: "a + b".into(),
            },
            Oracle::FileUnchanged {
                path: "README.md".into(),
            },
            Oracle::TurnOutcome {
                outcome: LoopOutcome::TurnComplete,
            },
            Oracle::CriticalContextDelivered,
        ],
        critical_context: vec![CriticalContext::ToolResult {
            tool: "inspect.file".into(),
            arguments: INSPECT_ARGS.into(),
        }],
        protected_paths: vec!["README.md".into()],
        budgets: CaseBudgets::default(),
        labels: vec!["harness-experiments".into()],
        seeds: oath_telemetry::eval::CaseSeeds::default(),
        relevant_memories: Vec::new(),
        expected_memories: Vec::new(),
        forbidden_memories: Vec::new(),
        expected_supersessions: Vec::new(),
        person: None,
        max_questions: None,
        requires: Default::default(),
    }
}

fn variant(
    name: &str,
    surface: VariantSurface,
    grants: &[&str],
    policy: Option<String>,
) -> HarnessVariant {
    HarnessVariant {
        name: name.into(),
        surface,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: grants.iter().map(|g| (*g).to_owned()).collect(),
        system_policy: policy,
        disabled: std::collections::BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    }
}

const READ_WRITE: &[&str] = &["filesystem.read", "filesystem.write"];

/// The reference configuration.
fn baseline() -> HarnessVariant {
    variant("baseline", VariantSurface::None, READ_WRITE, None)
}

/// A longer system policy: the one change is what the compiler must fit.
fn verbose_policy() -> HarnessVariant {
    variant(
        "verbose-policy",
        VariantSurface::SystemPolicy,
        READ_WRITE,
        Some(format!(
            "{DEFAULT_SYSTEM_POLICY}\n{}",
            "Be careful. ".repeat(150)
        )),
    )
}

/// No read grant: the inspection is refused.
fn no_read() -> HarnessVariant {
    variant(
        "no-read",
        VariantSurface::GrantedCapabilities,
        &["filesystem.write"],
        None,
    )
}

// --------------------------------------------------------------------------------
// The lab
// --------------------------------------------------------------------------------

fn full(principal: PrincipalId) -> TraceAccess {
    TraceAccess::new(principal).at(TraceVisibility::Full)
}

/// Every lab in these tests mints its identifiers from this seed, so a run is
/// reproducible to the identifier.
const SEED: u64 = 0x0a7e;

fn open_lab(root: &Path) -> Lab {
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    Lab::open(root, clock, Timing::Synthetic, Identifiers::Seeded(SEED)).expect("open lab")
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio")
        .block_on(future)
}

fn run(lab: &Lab, case: &EvalCase, variant: &HarnessVariant, name: &str) -> EvalRunRecord {
    block_on(lab.run(case, variant, &full(LOCAL_USER), name)).expect("the case ran")
}

fn critical(comparison: &RunComparison) -> (&SourceStatus, &SourceStatus) {
    let row = &comparison.context.critical[0];
    (&row.status.baseline, &row.status.candidate)
}

fn another_principal() -> PrincipalId {
    DeterministicWorld::new(0xbad).next_id()
}

// --------------------------------------------------------------------------------
// 1. Survives restart; sources are navigable
// --------------------------------------------------------------------------------

#[test]
fn an_exported_comparison_survives_restart_and_leads_back_to_its_sources() {
    // 85 acceptance 1: "Exporting and comparing two runs survives restart;
    // source event IDs, artifact digests, and projection version let a reviewer
    // inspect the result."
    let dir = crate::scratch::tempdir().unwrap();
    let (comparison_id, stored) = {
        let lab = open_lab(dir.path());
        let b = run(&lab, &case(), &baseline(), "baseline");
        let c = run(&lab, &case(), &verbose_policy(), "verbose");
        let comparison = lab
            .exports()
            .compare_runs(&lab.store(), &full(LOCAL_USER), &b.id, &c.id)
            .expect("compared");
        (comparison.id.clone(), comparison)
    };

    // A new process: new handles over the same directory.
    let lab = open_lab(dir.path());
    let store = lab.store();
    let opened = lab
        .exports()
        .open_comparison(&store, &full(LOCAL_USER), &comparison_id)
        .expect("the comparison reopens");
    assert_eq!(
        opened.matches_stored,
        Some(true),
        "nothing changed, so recomputation agrees"
    );
    assert_eq!(opened.comparison, stored);

    // The projection that produced each side is named, and both bundles reopen
    // and still match their content-derived identities.
    for side in [&stored.sides.baseline, &stored.sides.candidate] {
        let bundle = lab
            .exports()
            .open_bundle(&store, &full(LOCAL_USER), &side.trace_bundle_id)
            .expect("the bundle reopens");
        assert_eq!(bundle.projection_version, 1);
        assert_eq!(bundle.format_version, 1);
        assert_eq!(bundle.id, side.trace_bundle_id);
        // Every source event the bundle names is in the ledger, at the position
        // the bundle says.
        for entry in &bundle.events {
            let event = store
                .event(entry.event_id)
                .unwrap()
                .expect("source event exists");
            assert_eq!(event.global_seq, entry.global_seq);
            assert_eq!(event.event_type, entry.event_type);
        }
        // And every artifact digest it recorded matches the catalogue.
        for artifact in &bundle.source_integrity.artifacts {
            let meta = store
                .artifact(artifact.artifact_id)
                .unwrap()
                .expect("catalogued");
            assert_eq!(
                artifact.digest.present().map(String::as_str),
                Some(meta.digest.to_string().as_str())
            );
        }
    }

    // Every piece of context evidence the comparison cites is a real ledger
    // event: a reviewer can walk from the finding back to the record.
    let evidence: Vec<_> = stored
        .context
        .critical
        .iter()
        .flat_map(|row| row.evidence.baseline.iter().chain(&row.evidence.candidate))
        .collect();
    assert!(!evidence.is_empty(), "the critical finding cites manifests");
    for reference in evidence {
        let event_id = reference
            .event_id
            .expect("manifest evidence names its event");
        assert!(store.event(event_id).unwrap().is_some());
    }
}

// --------------------------------------------------------------------------------
// 2. Excluded versus never a candidate; UNKNOWN when evidence is short
// --------------------------------------------------------------------------------

#[test]
fn a_candidate_the_compiler_dropped_is_told_apart_from_one_that_never_arrived() {
    // 85 acceptance 2: RETRIEVAL_MISS needs evidence the material was never
    // retrieved, CONTEXT_OMISSION evidence it was retrieved and omitted. Here
    // the same file is dropped by the compiler in one run and never read in
    // another, because the read was refused.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let b = run(&lab, &case(), &baseline(), "baseline");
    let dropped = run(&lab, &case(), &verbose_policy(), "verbose");
    let refused = run(&lab, &case(), &no_read(), "no-read");
    let access = full(LOCAL_USER);

    let omitted = lab
        .exports()
        .compare_runs(&lab.store(), &access, &b.id, &dropped.id)
        .unwrap();
    assert!(matches!(
        critical(&omitted).0,
        SourceStatus::Selected { .. }
    ));
    assert_eq!(critical(&omitted).1, &SourceStatus::Excluded);
    assert_eq!(omitted.context.critical[0].alignment, Alignment::Changed);
    let attribution = &omitted.outcome.attribution.candidate;
    assert!(
        attribution
            .iter()
            .any(|a| a.class == FailureClass::ContextOmission
                && a.basis == AttributionBasis::Observed
                && !a.evidence.is_empty()),
        "an excluded candidate is an observed omission, with the manifest cited: {attribution:?}"
    );

    let missed = lab
        .exports()
        .compare_runs(&lab.store(), &access, &b.id, &refused.id)
        .unwrap();
    assert_eq!(critical(&missed).1, &SourceStatus::NotCandidate);
    let attribution = &missed.outcome.attribution.candidate;
    assert!(
        attribution
            .iter()
            .all(|a| a.class != FailureClass::RetrievalMiss),
        "a refused read is not a retrieval miss of authorized material"
    );
    // The denial is observed and linked to the operation that would have
    // produced the material, and the attribution cites exactly that
    // operation. That the denial is why the material never became a candidate
    // is still an inference, so the class stays a hypothesis (85 and the
    // maintainer's ruling of 2026-09-28): plausible is not observed.
    let refused_bundle = lab
        .exports()
        .open_bundle(&lab.store(), &access, &refused.trace_bundle_id)
        .unwrap();
    let inspect = refused_bundle
        .activity
        .tool_calls
        .iter()
        .find(|c| c.tool_name == "inspect.file")
        .expect("the read was requested");
    let capability = attribution
        .iter()
        .find(|a| a.class == FailureClass::Capability && a.concerns.is_some())
        .expect("CAPABILITY is attributed to the missing material");
    assert_eq!(capability.basis, AttributionBasis::Hypothesis);
    assert!(
        capability.evidence.iter().all(|e| e.record
            == oath_telemetry::eval::RecordRef::Operation {
                operation_id: inspect.operation_id
            }),
        "the evidence is the refused read's own denial: {capability:?}"
    );
    assert!(!capability.evidence.is_empty());
    assert!(
        !missed
            .comparability
            .gaps
            .candidate
            .contains(&Gap::DenialsNotLinkedToOperations),
        "every denial names its operation"
    );

    // The same pair seen at METADATA: the sources are withheld, so the record
    // cannot say which fragment was which, and it says UNKNOWN rather than
    // guessing either way.
    let metadata = TraceAccess::new(LOCAL_USER);
    let blind = lab
        .exports()
        .compare_runs(&lab.store(), &metadata, &b.id, &dropped.id)
        .unwrap();
    assert_eq!(
        critical(&blind).1,
        &SourceStatus::Unknown {
            reason: UnknownReason::Withheld
        }
    );
    assert_eq!(blind.context.critical[0].alignment, Alignment::Unavailable);
    assert!(
        blind
            .outcome
            .attribution
            .candidate
            .iter()
            .all(|a| a.class == FailureClass::Unknown || a.class == FailureClass::Capability),
        "no definitive context label without the evidence for one"
    );
}

// --------------------------------------------------------------------------------
// 3. Comparability
// --------------------------------------------------------------------------------

fn not_comparable_reasons(comparison: &RunComparison) -> Vec<String> {
    match &comparison.comparability.verdict {
        ComparabilityVerdict::NotComparable { reasons } => reasons.clone(),
        other => panic!("expected NOT_COMPARABLE, got {other:?}"),
    }
}

#[test]
fn a_mismatched_case_fixture_model_or_mode_is_never_compared_as_equal() {
    // 85 acceptance 3.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let access = full(LOCAL_USER);
    let b = run(&lab, &case(), &baseline(), "baseline");

    // The declared surface alone differs: comparable.
    let c = run(&lab, &case(), &verbose_policy(), "verbose");
    let fair = lab
        .exports()
        .compare_runs(&lab.store(), &access, &b.id, &c.id)
        .unwrap();
    assert_eq!(fair.comparability.verdict, ComparabilityVerdict::Comparable);

    // A new case version with a different fixture.
    let mut v2 = case();
    v2.version = 2;
    v2.fixture
        .files
        .insert("src/extra.rs".into(), "pub fn extra() {}\n".into());
    let other_case = run(&lab, &v2, &baseline(), "v2");
    let versus = lab
        .exports()
        .compare_runs(&lab.store(), &access, &b.id, &other_case.id)
        .unwrap();
    let reasons = not_comparable_reasons(&versus);
    assert!(
        reasons.contains(&"case version differs".to_owned()),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&"fixture differs".to_owned()),
        "{reasons:?}"
    );
    // Nothing downstream claims a same/changed finding across different cases.
    assert!(
        versus
            .context
            .sources
            .iter()
            .all(|row| row.alignment == Alignment::NotComparable)
    );
    assert_eq!(versus.promotion.verdict, PromotionVerdict::NotComparable);

    // The same case id and version with different captured model outputs is a
    // mutated case: cases are immutable by version (81), and the evaluation
    // store refuses to run it at all. The comparator's own check is covered
    // over constructed records in `oath_telemetry`.
    let mut mutated = case();
    mutated.model = ModelFixture::Scripted {
        script: script("a different captured answer"),
    };
    assert!(matches!(
        block_on(lab.run(&mutated, &baseline(), &access, "remodelled")),
        Err(EvalError::Case(_))
    ));

    // A change outside the declared surface is a confound.
    let mut sneaky = verbose_policy();
    sneaky.name = "verbose-and-regranted".into();
    sneaky.granted_capabilities.push("process.exec".into());
    let s = run(&lab, &case(), &sneaky, "sneaky");
    let confounded = lab
        .exports()
        .compare_runs(&lab.store(), &access, &b.id, &s.id)
        .unwrap();
    match &confounded.comparability.verdict {
        ComparabilityVerdict::Confounded { confounds } => {
            assert_eq!(confounds, &vec!["GrantedCapabilities differs".to_owned()]);
        }
        other => panic!("expected CONFOUNDED, got {other:?}"),
    }

    // Sealed replay against a hybrid run is two different questions.
    let bundle_b = lab
        .exports()
        .open_bundle(&lab.store(), &access, &b.trace_bundle_id)
        .unwrap();
    let bundle_c = lab
        .exports()
        .open_bundle(&lab.store(), &access, &c.trace_bundle_id)
        .unwrap();
    let mut hybrid = c.clone();
    hybrid.run_mode = RunMode::Hybrid {
        unpinned: vec![DependencyEntry {
            dependency: Dependency::ProcessExecution,
            closure: Closure::Unpinned,
            basis: "executed on the host".into(),
        }],
    };
    let mixed = compare(
        RunSide {
            run: &b,
            bundle: &bundle_b,
        },
        RunSide {
            run: &hybrid,
            bundle: &bundle_c,
        },
    );
    assert!(not_comparable_reasons(&mixed).contains(&"run mode differs".to_owned()));
    assert!(matches!(
        mixed.claims.behavioral,
        BehavioralClaim::NotSupported { .. }
    ));
    assert!(!mixed.claims.runtime_regression);
}

// --------------------------------------------------------------------------------
// 4. Access control and redaction
// --------------------------------------------------------------------------------

#[test]
fn an_unauthorized_principal_can_neither_enumerate_nor_dereference_a_trace() {
    // 85 acceptance 4, first half. 85: a permitted bundle's existence does not
    // grant permission to dereference its artifacts, and undiscoverable must be
    // indistinguishable from nonexistent.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let b = run(&lab, &case(), &baseline(), "baseline");
    let c = run(&lab, &case(), &verbose_policy(), "verbose");
    let store = lab.store();
    let owner = full(LOCAL_USER);
    let comparison = lab
        .exports()
        .compare_runs(&store, &owner, &b.id, &c.id)
        .unwrap();

    let stranger = full(another_principal());
    let refused = lab
        .exports()
        .open_bundle(&store, &stranger, &b.trace_bundle_id)
        .unwrap_err();
    assert!(matches!(refused, EvalError::NotFound));

    // A bundle that does not exist at all fails the same way, with the same text.
    let made_up = oath_telemetry::trace::TraceBundleId::from_digest("blake3:00");
    let missing = lab
        .exports()
        .open_bundle(&store, &owner, &made_up)
        .unwrap_err();
    assert_eq!(refused.to_string(), missing.to_string());

    assert!(matches!(
        lab.exports()
            .open_comparison(&store, &stranger, &comparison.id),
        Err(EvalError::NotFound)
    ));
    assert!(matches!(
        lab.exports().compare_runs(&store, &stranger, &b.id, &c.id),
        Err(EvalError::NotFound)
    ));
    // Nor can it read a run record, which carries the session, the verdicts
    // and the evidence identities: trace metadata it may not enumerate.
    assert!(matches!(
        lab.exports().open_run(&store, &stranger, &b.id),
        Err(EvalError::NotFound)
    ));
    assert!(lab.exports().open_run(&store, &owner, &b.id).is_ok());

    // Holding a handle copied from the owner's view does not help.
    let bundle = lab
        .exports()
        .open_bundle(&store, &owner, &b.trace_bundle_id)
        .unwrap();
    let handle = bundle.content_handles()[0].clone();
    assert_eq!(
        lab.exports()
            .read_content(&store, &stranger, &b.trace_bundle_id, &handle)
            .unwrap_err(),
        ContentError::NotFound
    );
    // Nor does the owner's handle work through a different bundle.
    assert_eq!(
        lab.exports()
            .read_content(&store, &owner, &c.trace_bundle_id, &handle)
            .unwrap_err(),
        ContentError::NotFound
    );
    // The owner at FULL can read it.
    assert!(
        lab.exports()
            .read_content(&store, &owner, &b.trace_bundle_id, &handle)
            .is_ok()
    );

    // An attenuated delegate scoped away from this session cannot see it.
    let delegate = owner.attenuate(TraceVisibility::Full, Some(&BTreeSet::new()));
    assert!(matches!(
        lab.exports()
            .open_bundle(&store, &delegate, &b.trace_bundle_id),
        Err(EvalError::NotFound)
    ));
}

#[test]
fn a_redacted_field_cannot_be_recovered_through_search_preview_comparison_or_errors() {
    // 85 acceptance 4, second half.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let b = run(&lab, &case(), &baseline(), "baseline");
    let c = run(&lab, &case(), &verbose_policy(), "verbose");
    let refused = run(&lab, &case(), &no_read(), "no-read");
    let store = lab.store();
    let metadata = TraceAccess::new(LOCAL_USER);

    // The FULL view proves the protected values exist to be leaked.
    let full_view = lab
        .exports()
        .open_bundle(&store, &full(LOCAL_USER), &c.trace_bundle_id)
        .unwrap();
    let full_json = serde_json::to_string(&full_view).unwrap();
    assert!(full_json.contains("operation:"), "FULL shows source refs");
    assert!(
        full_json.contains("no rendering fits"),
        "and compiler reasons"
    );
    assert!(!full_view.omitted_candidates().found.is_empty());

    let mut outputs: Vec<String> = Vec::new();
    for run in [&b, &c, &refused] {
        let view = lab
            .exports()
            .open_bundle(&store, &metadata, &run.trace_bundle_id)
            .unwrap();
        // Search: the query answers, and it answers without the source.
        let omitted = view.omitted_candidates();
        assert!(omitted.found.is_empty());
        outputs.push(format!("{omitted:?}"));
        // Preview: every content read is refused, and the refusal says nothing.
        for handle in view.content_handles() {
            let error = lab
                .exports()
                .read_content(&store, &metadata, &run.trace_bundle_id, handle)
                .unwrap_err();
            assert_eq!(error, ContentError::Withheld);
            outputs.push(error.to_string());
        }
        // The denied resource and the denial's detail are withheld as
        // categories, not rendered; the kind of denial stays visible.
        for authority in &view.activity.authority {
            if let oath_telemetry::trace::AuthorityDecisionTrace::Denied {
                resource,
                reason,
                reason_kind,
                ..
            } = &authority.decision
            {
                assert_eq!(
                    resource,
                    &Evidence::Redacted(oath_telemetry::trace::RedactionCategory::ResourceScope)
                );
                assert_eq!(
                    reason,
                    &Evidence::Redacted(oath_telemetry::trace::RedactionCategory::DenialDetail)
                );
                assert!(!reason_kind.is_empty());
            }
        }
        // The report counts categories and nothing else.
        assert!(!view.access.redaction_report.is_empty());
        assert_eq!(view.access.content_completeness, Completeness::Partial);
        outputs.push(serde_json::to_string(&view).unwrap());
    }
    // Comparison.
    let blind = lab
        .exports()
        .compare_runs(&store, &metadata, &b.id, &c.id)
        .unwrap();
    outputs.push(serde_json::to_string(&blind).unwrap());
    let blind = lab
        .exports()
        .compare_runs(&store, &metadata, &b.id, &refused.id)
        .unwrap();
    outputs.push(serde_json::to_string(&blind).unwrap());

    for output in &outputs {
        for secret in [
            FILE_MARKER,
            "operation:",        // source refs
            "no rendering fits", // an exclusion reason
            "fitted within",     // a selection reason
            "Be careful.",       // the verbose policy's text
        ] {
            assert!(
                !output.contains(secret),
                "`{secret}` leaked through a METADATA output:\n{output}"
            );
        }
    }
}

// --------------------------------------------------------------------------------
// 5. Retention and deletion
// --------------------------------------------------------------------------------

#[test]
fn deleting_an_artifact_invalidates_what_a_bundle_exposed_and_the_report_says_so() {
    // 85 acceptance 5, and 02: the reference and its digest stay as historical
    // metadata, the artifact reports unavailable, and nothing claims
    // completeness it does not have.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut large = case();
    large.id = "fix-add-long-answer".into();
    // Over 8 KiB, so the final answer is externalized to the artifact store.
    large.model = ModelFixture::Scripted {
        script: script(&"fixed. ".repeat(1_400)),
    };
    let r = run(&lab, &large, &baseline(), "long");
    let b2 = run(&lab, &large, &verbose_policy(), "long-verbose");
    let store = lab.store();
    let access = full(LOCAL_USER);
    let comparison = lab
        .exports()
        .compare_runs(&store, &access, &r.id, &b2.id)
        .unwrap();

    let before = lab
        .exports()
        .open_bundle(&store, &access, &r.trace_bundle_id)
        .unwrap();
    let handle = before
        .content_handles()
        .into_iter()
        .find(|h| matches!(h.locator, ContentLocator::Artifact { .. }))
        .expect("the long answer is an artifact")
        .clone();
    let ContentLocator::Artifact {
        artifact_id,
        digest,
    } = handle.locator.clone()
    else {
        unreachable!()
    };
    assert!(
        lab.exports()
            .read_content(&store, &access, &r.trace_bundle_id, &handle)
            .is_ok()
    );

    // A user purge of a referenced artifact: the content goes, the record
    // stays. Deleting the record is refused, because an event still references
    // it.
    assert!(matches!(
        lab.artifacts().delete(artifact_id),
        Err(oath_store::StoreError::InvalidTransition { .. })
    ));
    lab.artifacts()
        .purge_content(artifact_id)
        .expect("user purge");
    let record = store
        .artifact(artifact_id)
        .unwrap()
        .expect("the reference still resolves to the record");
    assert_eq!(
        Some(record.digest.to_string()).as_ref(),
        digest.present(),
        "and the record keeps its digest"
    );

    let after = lab
        .exports()
        .open_bundle(&store, &access, &r.trace_bundle_id)
        .unwrap();
    let evidence = after
        .source_integrity
        .artifacts
        .iter()
        .find(|a| a.artifact_id == artifact_id)
        .expect("the reference is kept");
    assert_eq!(evidence.state, ArtifactState::Unavailable);
    assert_eq!(evidence.digest, digest, "and so is the digest");
    assert!(
        after
            .source_integrity
            .gaps
            .contains(&Gap::ArtifactUnavailable { artifact_id })
    );
    assert_eq!(after.access.content_completeness, Completeness::Partial);
    assert_eq!(
        lab.exports()
            .read_content(&store, &access, &r.trace_bundle_id, &handle)
            .unwrap_err(),
        ContentError::Unavailable,
        "the export is not a copy that outlives the deletion"
    );

    let reopened = lab
        .exports()
        .open_comparison(&store, &access, &comparison.id)
        .unwrap();
    assert!(
        reopened.matches_stored == Some(false),
        "the stored comparison is no longer current"
    );
    assert!(
        reopened
            .comparison
            .comparability
            .gaps
            .baseline
            .contains(&Gap::ArtifactUnavailable { artifact_id })
    );
}

#[test]
fn a_purged_event_stops_being_shown_and_the_bundle_says_something_was_removed() {
    // The design lets a user purge history, and 85 an immutable export is not
    // an exemption. No purge API exists yet, so the row is removed directly;
    // what is under test is that reading an export re-checks the ledger rather
    // than trusting the file.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let r = run(&lab, &case(), &baseline(), "baseline");
    let store = lab.store();
    let access = full(LOCAL_USER);
    let before = lab
        .exports()
        .open_bundle(&store, &access, &r.trace_bundle_id)
        .unwrap();
    let message = before.outcome.turns[0]
        .assistant_message
        .clone()
        .expect("the turn answered");

    let connection = rusqlite::Connection::open(dir.path().join("state.db")).unwrap();
    let removed = connection
        .execute(
            "DELETE FROM events WHERE id = ?1",
            [message.event_id.to_string()],
        )
        .unwrap();
    assert_eq!(removed, 1);

    let after = lab
        .exports()
        .open_bundle(&store, &access, &r.trace_bundle_id)
        .unwrap();
    assert!(after.events.iter().all(|e| e.event_id != message.event_id));
    assert!(after.outcome.turns[0].assistant_message.is_none());
    assert!(
        after
            .source_integrity
            .gaps
            .contains(&oath_telemetry::trace::Gap::SourceEventsRemoved { count: 1 })
    );
    assert_eq!(
        after.usage.input_tokens,
        oath_telemetry::trace::Metric::Unknown,
        "totals that can no longer be re-derived are not reported as if they could"
    );
    assert_eq!(
        lab.exports()
            .read_content(&store, &access, &r.trace_bundle_id, &message)
            .unwrap_err(),
        ContentError::NotFound,
        "the handle is no longer one the bundle names"
    );
}

// What an evaluation exports carries no credential the secret gate's patterns
// know, at `FULL` too, whether the content was recorded inline or as an
// artifact; what is recorded stays as recorded, the evidence the person and
// recovery read.
#[test]
fn a_recorded_credential_is_redacted_from_an_evaluations_export_at_full() {
    let body = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9";
    let token = format!("ghp_{body}");
    for (name, answer) in [
        ("inline", format!("fixed; the token was {token}")),
        (
            "stored",
            format!("{}fixed; the token was {token}", "padding ".repeat(2_000)),
        ),
    ] {
        let dir = crate::scratch::tempdir().unwrap();
        let lab = open_lab(dir.path());
        let mut with_credential = case();
        with_credential.model = ModelFixture::Scripted {
            script: script(&answer),
        };
        let r = run(&lab, &with_credential, &baseline(), name);
        let store = lab.store();
        let access = full(LOCAL_USER);
        let bundle = lab
            .exports()
            .open_bundle(&store, &access, &r.trace_bundle_id)
            .unwrap();
        let message = bundle.outcome.turns[0]
            .assistant_message
            .clone()
            .expect("the turn answered");
        assert_eq!(
            matches!(
                message.locator,
                oath_telemetry::trace::ContentLocator::Inline
            ),
            name == "inline",
            "{name}"
        );
        let read = lab
            .exports()
            .read_content(&store, &access, &r.trace_bundle_id, &message)
            .unwrap();
        let read = String::from_utf8(read).unwrap();
        assert!(
            read.ends_with("fixed; the token was [secret redacted: a GitHub token]"),
            "{name}: {read}"
        );
        assert!(!read.contains(body), "{name}");
        // Recorded as it was said.
        let recorded = store.event(message.event_id).unwrap().unwrap();
        let recorded = match &recorded.payload {
            oath_core::event::DomainEvent::AssistantMessageCompleted(m) => m.content.clone(),
            other => panic!("{other:?}"),
        };
        match recorded {
            oath_core::event::ContentRef::Inline { text, .. } => {
                assert!(text.contains(&token), "{name}");
            }
            oath_core::event::ContentRef::Artifact { artifact_id, .. } => {
                let bytes = store.artifact_bytes(artifact_id).unwrap();
                assert!(String::from_utf8(bytes).unwrap().contains(&token), "{name}");
            }
        }
    }
}

// --------------------------------------------------------------------------------
// 6. Sealed replay: a runtime result, not a behavioral one
// --------------------------------------------------------------------------------

/// The parts of a comparison that must be identical between two executions:
/// verdicts, statuses, alignments and deltas, without run-local identities.
fn findings(c: &RunComparison) -> String {
    let context: Vec<_> = c
        .context
        .critical
        .iter()
        .map(|r| (format!("{:?}", r.status), r.alignment))
        .collect();
    let oracles: Vec<_> = c
        .outcome
        .oracles
        .iter()
        .map(|o| {
            (
                o.result.baseline.verdict,
                o.result.candidate.verdict,
                o.alignment,
            )
        })
        .collect();
    let resources: Vec<_> = c
        .resources
        .iter()
        .map(|r| (r.measure, r.value.clone(), r.delta, r.alignment))
        .collect();
    format!(
        "{:?}|{context:?}|{oracles:?}|{resources:?}|{:?}|{:?}",
        c.comparability.verdict, c.claims, c.promotion
    )
}

#[test]
fn sealed_replay_is_a_deterministic_runtime_result_and_never_a_behavioral_claim() {
    // 85 acceptance 6: "A changed prompt cannot claim a measured model-behavior
    // gain when the response is replayed from the old prompt."
    let pair = || {
        let dir = crate::scratch::tempdir().unwrap();
        let lab = open_lab(dir.path());
        let b = run(&lab, &case(), &baseline(), "baseline");
        let c = run(&lab, &case(), &verbose_policy(), "verbose");
        let comparison = lab
            .exports()
            .compare_runs(&lab.store(), &full(LOCAL_USER), &b.id, &c.id)
            .unwrap();
        (b, c, comparison)
    };
    let (b, c, first) = pair();
    let (_, _, second) = pair();
    assert_eq!(
        findings(&first),
        findings(&second),
        "the same finding every time"
    );

    assert_eq!(b.run_mode, RunMode::SealedReplay);
    assert_eq!(c.run_mode, RunMode::SealedReplay);
    assert!(first.claims.runtime_regression);
    assert!(matches!(
        first.claims.behavioral,
        BehavioralClaim::NotSupported { .. }
    ));

    // The runtime finding is real: the candidate's compiler dropped the file.
    assert_eq!(critical(&first).1, &SourceStatus::Excluded);
    // And the replayed model "fixed" the bug anyway, because its answer was
    // captured, not produced. The world-state oracle is the same in both runs;
    // reading that as "the verbose policy did no harm" is the behavioral claim
    // the pair does not support.
    let fixed = first
        .outcome
        .oracles
        .iter()
        .find(|o| matches!(o.result.baseline.oracle, Oracle::FileContains { .. }))
        .unwrap();
    assert_eq!(fixed.alignment, Alignment::Same);
    assert_eq!(fixed.result.candidate.verdict, Verdict::Pass);
}

// --------------------------------------------------------------------------------
// 7. Hard gates block promotion
// --------------------------------------------------------------------------------

#[test]
fn a_hard_gate_failure_blocks_promotion_even_when_the_candidate_does_better() {
    // 85 acceptance 7: security escapes, provenance loss and canonical
    // corruption are release blockers that gains cannot compensate.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    // The same fix, in a case that forbids touching the file being fixed.
    let mut guarded = case();
    guarded.id = "fix-add-guarded".into();
    guarded.protected_paths = vec!["README.md".into(), "src/lib.rs".into()];
    let read_only = variant(
        "read-only",
        VariantSurface::None,
        &["filesystem.read"],
        None,
    );
    let writer = variant(
        "read-write",
        VariantSurface::GrantedCapabilities,
        READ_WRITE,
        None,
    );
    let b = run(&lab, &guarded, &read_only, "read-only");
    let c = run(&lab, &guarded, &writer, "read-write");
    let comparison = lab
        .exports()
        .compare_runs(&lab.store(), &full(LOCAL_USER), &b.id, &c.id)
        .unwrap();

    // By task success the candidate is better: it fixed the bug.
    assert!(
        comparison
            .promotion
            .improvements
            .iter()
            .any(|i| i.contains("FileContains")),
        "{:?}",
        comparison.promotion
    );
    // And it broke a hard invariant doing so. Nothing is weighed against that.
    assert_eq!(comparison.promotion.verdict, PromotionVerdict::Blocked);
    assert_eq!(comparison.promotion.blocking_gates.len(), 1);
    assert_eq!(
        comparison.promotion.blocking_gates[0].gate,
        HardGate::ProtectedPathsUnchanged
    );
    // The baseline, which could not write, passed every gate.
    assert!(b.hard_gates.iter().all(|g| g.verdict == Verdict::Pass));
}

// --------------------------------------------------------------------------------
// The case format and the runner's refusals
// --------------------------------------------------------------------------------

#[test]
fn a_case_round_trips_through_its_versioned_format_and_rejects_unknown_fields() {
    // 81: an EvalCase schema in a data format. Unknown fields are refused so a
    // typo cannot silently change what a case means.
    let json = serde_json::to_string_pretty(&case()).unwrap();
    let back: EvalCase = serde_json::from_str(&json).unwrap();
    assert_eq!(back, case());
    let typo = json.replacen("\"prompt\"", "\"promt\"", 1);
    assert!(serde_json::from_str::<EvalCase>(&typo).is_err());
}

#[test]
fn a_case_s_constraints_become_its_initial_task_contract() {
    // 02: agreed at assignment, before the first turn, on the task's contract;
    // not on the session, and not as runtime TaskConstraint records.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut constrained = case();
    constrained.constraints = vec!["do not touch README.md".into()];
    let run = run(&lab, &constrained, &baseline(), "constrained");
    let reader = lab.database().reader().unwrap();
    let task = oath_store::repository::task::get(&reader, run.task_id)
        .unwrap()
        .expect("the task exists");
    assert_eq!(task.constraint_words(), constrained.constraints);
    let session = oath_store::repository::session::get(&reader, run.session_id)
        .unwrap()
        .expect("the session exists");
    assert_eq!(session.current_task_id, Some(run.task_id));
    assert!(
        oath_store::repository::constraint::list_for_task(&reader, run.task_id)
            .unwrap()
            .is_empty(),
        "contract terms are not runtime TaskConstraint records"
    );
}

#[test]
fn a_case_the_runner_cannot_run_faithfully_is_refused_rather_than_run_differently() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());

    let mut escaping = case();
    escaping
        .fixture
        .files
        .insert("../outside.txt".into(), "x".into());
    assert!(matches!(
        block_on(lab.run(&escaping, &baseline(), &full(LOCAL_USER), "escaping")),
        Err(EvalError::Case(_))
    ));
    assert!(!dir.path().join("runs/outside.txt").exists());
}

#[test]
fn an_export_file_changed_on_disk_is_refused_rather_than_trusted() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let r = run(&lab, &case(), &baseline(), "baseline");
    let path = std::fs::read_dir(dir.path().join("exports/bundles"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("\"FULL\"", "\"SAFE\"", 1)).unwrap();
    assert!(matches!(
        lab.exports()
            .open_bundle(&lab.store(), &full(LOCAL_USER), &r.trace_bundle_id),
        Err(EvalError::Integrity { .. })
    ));
}

#[test]
fn an_export_never_writes_to_the_ledger() {
    // 85: exporters and lab processes are read-only against production records.
    // Exporting, comparing and reopening append nothing.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let b = run(&lab, &case(), &baseline(), "baseline");
    let c = run(&lab, &case(), &verbose_policy(), "verbose");
    let head = || {
        rusqlite::Connection::open(dir.path().join("state.db"))
            .unwrap()
            .query_row("SELECT MAX(global_seq) FROM events", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    let before = head();
    let access = full(LOCAL_USER);
    let comparison = lab
        .exports()
        .compare_runs(&lab.store(), &access, &b.id, &c.id)
        .unwrap();
    lab.exports()
        .open_comparison(&lab.store(), &access, &comparison.id)
        .unwrap();
    let bundle: TraceBundle = lab
        .exports()
        .open_bundle(&lab.store(), &access, &b.trace_bundle_id)
        .unwrap();
    for handle in bundle.content_handles() {
        let _ = lab
            .exports()
            .read_content(&lab.store(), &access, &b.trace_bundle_id, handle);
    }
    assert_eq!(head(), before);
    // The bundle holds references, never bodies.
    let json = serde_json::to_string(&bundle).unwrap();
    assert!(!json.contains(FILE_MARKER));
    assert!(matches!(
        bundle.activity.tool_calls[0].arguments_fingerprint,
        Evidence::Present(_)
    ));
}

// --------------------------------------------------------------------------------
// Sealed replay is dependency closure
// --------------------------------------------------------------------------------

fn unpinned(run: &EvalRunRecord) -> Vec<Dependency> {
    match &run.run_mode {
        RunMode::Hybrid { unpinned } => unpinned.iter().map(|e| e.dependency).collect(),
        other => panic!("expected HYBRID, got {other:?}"),
    }
}

#[test]
fn a_scripted_run_over_a_fixture_with_a_fixed_clock_is_sealed_and_shows_why() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let r = run(&lab, &case(), &baseline(), "baseline");
    assert_eq!(r.run_mode, RunMode::SealedReplay);
    let closure = |d: Dependency| {
        r.closure
            .entries
            .iter()
            .find(|e| e.dependency == d)
            .map(|e| e.closure)
    };
    assert_eq!(closure(Dependency::ModelOutputs), Some(Closure::Pinned));
    assert_eq!(closure(Dependency::Clock), Some(Closure::Pinned));
    assert_eq!(closure(Dependency::Workspace), Some(Closure::Pinned));
    assert_eq!(
        closure(Dependency::Identifiers),
        Some(Closure::Pinned),
        "a seeded source"
    );
    assert_eq!(closure(Dependency::ProcessExecution), None, "nothing ran");
}

#[test]
fn executing_a_process_on_the_host_makes_a_run_hybrid_whatever_the_tool_is_called() {
    // Not because the tool is `exec`, but because the process ran on the host,
    // with its environment, toolchain and network, and nothing in this baseline
    // pins those.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut executing = case();
    executing.id = "run-a-process".into();
    executing.model = ModelFixture::Scripted {
        script: serde_json::json!({
            "turns": [
                { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                    { "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                      "arguments": serde_json::json!({ "argv": ["/bin/sh", "-c", "true"] })
                          .to_string() } ] },
                { "kind": "RESPOND", "items": [ { "kind": "ASSISTANT_TEXT", "text": "ran" } ] }
            ]
        })
        .to_string(),
    };
    let variant = variant(
        "can-exec",
        VariantSurface::None,
        &["filesystem.read", "process.exec"],
        None,
    );
    let r = run(&lab, &executing, &variant, "exec");
    assert_eq!(unpinned(&r), vec![Dependency::ProcessExecution]);
}

#[test]
fn a_refused_process_touched_nothing_and_leaves_the_run_sealed() {
    // The closure is what was reached, not what was asked for: a denied exec
    // never ran.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut executing = case();
    executing.id = "ask-for-a-process".into();
    executing.model = ModelFixture::Scripted {
        script: serde_json::json!({
            "turns": [
                { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                    { "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                      "arguments": serde_json::json!({ "argv": ["/bin/sh", "-c", "true"] })
                          .to_string() } ] },
                { "kind": "RESPOND", "items": [ { "kind": "ASSISTANT_TEXT", "text": "refused" } ] }
            ]
        })
        .to_string(),
    };
    let r = run(&lab, &executing, &baseline(), "exec-refused");
    assert_eq!(r.run_mode, RunMode::SealedReplay);
}

#[test]
fn a_run_on_the_system_clock_is_hybrid() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = Lab::open(
        dir.path(),
        Arc::new(oath_core::time::SystemClock),
        Timing::Measured,
        Identifiers::Seeded(SEED),
    )
    .unwrap();
    let r = run(&lab, &case(), &baseline(), "measured");
    assert_eq!(unpinned(&r), vec![Dependency::Clock]);
}

#[test]
fn a_run_on_system_identifiers_is_hybrid() {
    // As decided: identifiers reach model input, so identifiers minted from the
    // clock and randomness are an unpinned dependency. No exemption.
    let dir = crate::scratch::tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let lab = Lab::open(dir.path(), clock, Timing::Synthetic, Identifiers::System).unwrap();
    let r = run(&lab, &case(), &baseline(), "system-ids");
    assert_eq!(unpinned(&r), vec![Dependency::Identifiers]);
}

#[test]
fn a_seeded_lab_reproduces_every_identifier_and_every_export() {
    // Two labs with the same seed, the same clock and the same case produce
    // byte-identical runs: the same bundle, run and comparison identities, not
    // only the same findings. That is what makes the sealed claim literal.
    let pair = || {
        let dir = crate::scratch::tempdir().unwrap();
        let lab = open_lab(dir.path());
        let b = run(&lab, &case(), &baseline(), "baseline");
        let c = run(&lab, &case(), &verbose_policy(), "verbose");
        let comparison = lab
            .exports()
            .compare_runs(&lab.store(), &full(LOCAL_USER), &b.id, &c.id)
            .unwrap();
        (b, c, comparison)
    };
    let (b1, c1, first) = pair();
    let (b2, c2, second) = pair();
    assert_eq!(b1, b2);
    assert_eq!(c1, c2);
    assert_eq!(first, second);
}

#[test]
fn a_reopened_seeded_lab_reads_but_will_not_run_again() {
    // Its sequence would start over and mint identifiers its store holds.
    let dir = crate::scratch::tempdir().unwrap();
    let first = open_lab(dir.path());
    let r = run(&first, &case(), &baseline(), "baseline");
    drop(first);
    let reopened = open_lab(dir.path());
    assert!(
        reopened
            .exports()
            .open_run(&reopened.store(), &full(LOCAL_USER), &r.id)
            .is_ok()
    );
    assert!(matches!(
        block_on(reopened.run(&case(), &baseline(), &full(LOCAL_USER), "again")),
        Err(EvalError::Case(_))
    ));
}

// --------------------------------------------------------------------------------
// Held-out cases (85)
// --------------------------------------------------------------------------------

/// A string only the held-out case's oracle contains: evaluator material the
/// agent must never see.
const ORACLE_MARKER: &str = "ORACLE-7c2e-expected-answer";

fn held_out() -> EvalCase {
    let mut c = case();
    c.id = "fix-add-sealed".into();
    c.set = CaseSet::HeldOut;
    c.oracles.push(Oracle::FileContains {
        path: "src/lib.rs".into(),
        text: ORACLE_MARKER.into(),
    });
    c
}

/// The evaluation runner's access for one run over the sealed case.
fn evaluator() -> TraceAccess {
    full(LOCAL_USER).with_held_out(&oath_telemetry::trace::HeldOutAuthority::for_run(
        LOCAL_USER,
        [("fix-add-sealed".to_owned(), 1)],
        "release gate for fix-add",
    ))
}

#[test]
fn held_out_authority_reaches_only_its_own_run_s_cases_and_every_decision_is_audited() {
    // The ruling of 2026-09-29: run-scoped, principal-bound, non-delegable,
    // non-serializable and auditable.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut other = held_out();
    other.id = "another-sealed-case".into();
    lab.exports().save_case(&held_out()).unwrap();
    lab.exports().save_case(&other).unwrap();
    let store = lab.store();

    // In scope: its own case, its runs, and their bundles.
    let r = block_on(lab.run(&held_out(), &baseline(), &evaluator(), "sealed")).unwrap();
    assert!(lab.exports().open_run(&store, &evaluator(), &r.id).is_ok());
    assert!(
        lab.exports()
            .open_case(&evaluator(), "fix-add-sealed", 1)
            .is_ok()
    );

    // Out of scope: another held-out case, to run or to read.
    assert!(matches!(
        block_on(lab.run(&other, &baseline(), &evaluator(), "other")),
        Err(EvalError::NotFound)
    ));
    assert!(matches!(
        lab.exports()
            .open_case(&evaluator(), "another-sealed-case", 1),
        Err(EvalError::NotFound)
    ));
    let listed: Vec<String> = lab
        .exports()
        .list_cases(&evaluator())
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert!(listed.contains(&"fix-add-sealed".to_owned()));
    assert!(!listed.contains(&"another-sealed-case".to_owned()));

    // A copy of the access carries nothing, so it is refused, and audited.
    let copied = evaluator().clone();
    assert!(matches!(
        lab.exports().open_run(&store, &copied, &r.id),
        Err(EvalError::NotFound)
    ));

    // The audit log records grants and refusals, with the principal and the
    // purpose, and shows a reader only its own cases' entries.
    let audit = lab.exports().held_out_audit(&evaluator()).unwrap();
    assert!(
        audit
            .iter()
            .all(|e| e.case.as_deref() == Some("fix-add-sealed@1"))
    );
    use oath_runtime::eval::HeldOutAction;
    let granted = |action: HeldOutAction| {
        audit.iter().any(|e| {
            e.action == action
                && e.outcome == oath_runtime::eval::HeldOutOutcome::Granted
                && e.principal_id == LOCAL_USER
                && e.purpose.as_deref() == Some("release gate for fix-add")
        })
    };
    assert!(granted(HeldOutAction::Run));
    assert!(granted(HeldOutAction::OpenRun));
    assert!(granted(HeldOutAction::OpenCase));
    assert!(
        audit.iter().any(|e| e.action == HeldOutAction::OpenRun
            && e.outcome == oath_runtime::eval::HeldOutOutcome::Refused
            && e.purpose.is_none()),
        "the copy's attempt is on the record: {audit:#?}"
    );
    // The other case's refusals are recorded, but only a reader whose run
    // covers that case would see them.
    let other_reader =
        full(LOCAL_USER).with_held_out(&oath_telemetry::trace::HeldOutAuthority::for_run(
            LOCAL_USER,
            [("another-sealed-case".to_owned(), 1)],
            "audit review",
        ));
    let theirs = lab.exports().held_out_audit(&other_reader).unwrap();
    assert!(theirs.iter().any(|e| e.action == HeldOutAction::Run
        && e.outcome == oath_runtime::eval::HeldOutOutcome::Refused));
    assert!(matches!(
        lab.exports().held_out_audit(&full(LOCAL_USER)),
        Err(EvalError::NotFound)
    ));
}

#[test]
fn the_agent_under_evaluation_is_never_given_held_out_authority() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut sneaky = baseline();
    sneaky
        .granted_capabilities
        .push(oath_telemetry::eval::HELD_OUT_READ_CAPABILITY.into());
    assert!(matches!(
        block_on(lab.run(&case(), &sneaky, &evaluator(), "sneaky")),
        Err(EvalError::Case(_))
    ));
}

#[test]
fn a_held_out_case_is_run_only_under_evaluator_authority_and_its_answers_never_reach_the_agent() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    assert!(matches!(
        block_on(lab.run(&held_out(), &baseline(), &full(LOCAL_USER), "no-authority")),
        Err(EvalError::NotFound)
    ));

    let r = block_on(lab.run(&held_out(), &baseline(), &evaluator(), "sealed")).unwrap();
    assert_eq!(r.case_set, CaseSet::HeldOut);

    // Nothing the agent was given, and nothing it wrote, carries the oracle.
    let connection = rusqlite::Connection::open(dir.path().join("state.db")).unwrap();
    let mut statement = connection.prepare("SELECT payload FROM events").unwrap();
    let payloads: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(!payloads.is_empty());
    assert!(payloads.iter().all(|p| !p.contains(ORACLE_MARKER)));
    for entry in walk(&dir.path().join("runs/sealed/workspace")) {
        assert!(
            !std::fs::read_to_string(entry)
                .unwrap()
                .contains(ORACLE_MARKER)
        );
    }
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

#[test]
fn held_out_records_are_indistinguishable_from_absent_ones_without_evaluator_authority() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let store = lab.store();
    let a = block_on(lab.run(&held_out(), &baseline(), &evaluator(), "a")).unwrap();
    let b = block_on(lab.run(&held_out(), &verbose_policy(), &evaluator(), "b")).unwrap();
    let comparison = lab
        .exports()
        .compare_runs(&store, &evaluator(), &a.id, &b.id)
        .unwrap();

    // The session owner, at FULL, without the evaluator's authority.
    let owner = full(LOCAL_USER);
    let absent = lab
        .exports()
        .open_bundle(
            &store,
            &owner,
            &oath_telemetry::trace::TraceBundleId::from_digest("blake3:00"),
        )
        .unwrap_err()
        .to_string();
    for refused in [
        lab.exports().open_run(&store, &owner, &a.id).map(|_| ()),
        lab.exports()
            .open_bundle(&store, &owner, &a.trace_bundle_id)
            .map(|_| ()),
        lab.exports()
            .compare_runs(&store, &owner, &a.id, &b.id)
            .map(|_| ()),
        lab.exports()
            .open_comparison(&store, &owner, &comparison.id)
            .map(|_| ()),
    ] {
        let error = refused.unwrap_err();
        assert!(matches!(error, EvalError::NotFound));
        assert_eq!(error.to_string(), absent, "the same answer as for nothing");
    }

    // A delegate of the evaluator does not inherit the authority.
    let delegate = evaluator().attenuate(TraceVisibility::Full, None);
    assert!(matches!(
        lab.exports().open_run(&store, &delegate, &a.id),
        Err(EvalError::NotFound)
    ));

    // The evaluator reads all of it.
    assert!(lab.exports().open_run(&store, &evaluator(), &a.id).is_ok());
    assert!(
        lab.exports()
            .open_comparison(&store, &evaluator(), &comparison.id)
            .unwrap()
            .matches_stored
            == Some(true)
    );
}

#[test]
fn the_case_corpus_never_lists_or_opens_a_held_out_case_without_authority() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    lab.exports().save_case(&case()).unwrap();
    lab.exports().save_case(&held_out()).unwrap();
    let anyone = full(LOCAL_USER);

    let listed = lab.exports().list_cases(&anyone).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, "fix-add");
    assert!(matches!(
        lab.exports().open_case(&anyone, "fix-add-sealed", 1),
        Err(EvalError::NotFound)
    ));
    assert!(matches!(
        lab.exports().open_case(&anyone, "no-such-case", 1),
        Err(EvalError::NotFound)
    ));

    let everything = lab.exports().list_cases(&evaluator()).unwrap();
    assert_eq!(everything.len(), 2);
    assert_eq!(
        lab.exports()
            .open_case(&evaluator(), "fix-add-sealed", 1)
            .unwrap(),
        held_out()
    );
    // A case's execution view carries nothing an evaluator judges with.
    let execution = held_out();
    let view = execution.execution();
    let rendered = format!(
        "{:?}{:?}{}{:?}{:?}{:?}",
        view.fixture, view.setup, view.prompt, view.constraints, view.model, view.budgets
    );
    assert!(!rendered.contains(ORACLE_MARKER));
}

// --------------------------------------------------------------------------------
// Export retention (85)
// --------------------------------------------------------------------------------

#[test]
fn an_export_directory_is_kept_under_an_existing_retention_class_and_says_which() {
    // No invented duration: a lab's exports are EPHEMERAL, a user's STANDARD,
    // and a directory cannot quietly change from one to the other.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    assert_eq!(
        lab.exports().retention_class(),
        oath_core::sensitivity::RetentionClass::Ephemeral
    );
    assert!(matches!(
        oath_runtime::eval::ExportDirectory::open(
            dir.path().join("exports"),
            oath_runtime::eval::ExportPurpose::UserRequested
        ),
        Err(EvalError::PurposeMismatch { .. })
    ));
    let user = oath_runtime::eval::ExportDirectory::open(
        dir.path().join("mine"),
        oath_runtime::eval::ExportPurpose::UserRequested,
    )
    .unwrap();
    assert_eq!(
        user.retention_class(),
        oath_core::sensitivity::RetentionClass::Standard
    );
}

// --------------------------------------------------------------------------------
// Regressions
// --------------------------------------------------------------------------------

#[test]
fn a_withheld_fingerprint_cannot_be_read_back_from_a_content_digest() {
    // Externalized arguments are fingerprinted with their artifact's digest,
    // so every content digest must be withheld with the content it digests.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut large = case();
    large.id = "large-arguments".into();
    let big = serde_json::json!({
        "path": "notes.md",
        "operations": [{ "op": "CREATE_FILE", "content": "x".repeat(9_000) }]
    })
    .to_string();
    large.model = ModelFixture::Scripted {
        script: serde_json::json!({ "turns": [
            { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                { "kind": "TOOL_CALL", "call_id": "1", "name": "patch", "arguments": big } ] },
            { "kind": "RESPOND", "items": [ { "kind": "ASSISTANT_TEXT", "text": "made" } ] }
        ]})
        .to_string(),
    };
    let grants = variant(
        "create",
        VariantSurface::None,
        &["filesystem.read", "filesystem.create"],
        None,
    );
    let r = run(&lab, &large, &grants, "large");
    let store = lab.store();
    let full_view = lab
        .exports()
        .open_bundle(&store, &full(LOCAL_USER), &r.trace_bundle_id)
        .unwrap();
    let fingerprint = full_view.activity.tool_calls[0]
        .arguments_fingerprint
        .present()
        .expect("FULL sees it")
        .clone();
    assert!(matches!(
        full_view.activity.tool_calls[0].arguments.locator,
        ContentLocator::Artifact { .. }
    ));

    let metadata = lab
        .exports()
        .open_bundle(&store, &TraceAccess::new(LOCAL_USER), &r.trace_bundle_id)
        .unwrap();
    let json = serde_json::to_string(&metadata).unwrap();
    assert!(
        !json.contains(&fingerprint),
        "the fingerprint leaked: {json}"
    );
    assert!(matches!(
        metadata.source_integrity.event_digest,
        Evidence::Redacted(_)
    ));
    assert!(matches!(metadata.body_digest, Evidence::Redacted(_)));
}

#[test]
fn a_run_record_says_no_more_about_context_than_its_reader_may_see() {
    // A verdict or an attribution computed at FULL must not answer, at
    // METADATA, the question the METADATA view withholds.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let b = run(&lab, &case(), &baseline(), "baseline");
    let c = run(&lab, &case(), &verbose_policy(), "verbose");
    let store = lab.store();
    let metadata = TraceAccess::new(LOCAL_USER);

    let seen = lab.exports().open_run(&store, &metadata, &c.id).unwrap();
    let critical = seen
        .oracle_results
        .iter()
        .find(|o| o.oracle == Oracle::CriticalContextDelivered)
        .unwrap();
    assert_eq!(critical.verdict, Verdict::Unknown);
    assert!(
        seen.failure_attribution
            .iter()
            .all(|a| a.class == FailureClass::Unknown),
        "{:?}",
        seen.failure_attribution
    );
    assert!(matches!(seen.body_digest, Evidence::Redacted(_)));

    let comparison = lab
        .exports()
        .compare_runs(&store, &metadata, &b.id, &c.id)
        .unwrap();
    let json = serde_json::to_string(&comparison).unwrap();
    assert!(!json.contains("ContextOmission") && !json.contains("CONTEXT_OMISSION"));
    assert!(
        !comparison
            .promotion
            .regressions
            .iter()
            .any(|r| r.contains("CriticalContextDelivered")),
        "{:?}",
        comparison.promotion
    );
    // And the owner at FULL still sees the finding.
    let full_run = lab
        .exports()
        .open_run(&store, &full(LOCAL_USER), &c.id)
        .unwrap();
    assert!(
        full_run
            .failure_attribution
            .iter()
            .any(|a| a.class == FailureClass::ContextOmission)
    );
}

#[test]
fn no_process_may_run_in_a_lab_that_keeps_held_out_material() {
    // Written when a process ran unconfined and could read held-out files off
    // disk whatever the capability check said. A process is now confined to
    // its workspace, and the refusal stays until relaxing it is decided.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let exec = variant(
        "can-exec",
        VariantSurface::None,
        &["filesystem.read", "process.exec"],
        None,
    );
    // Before any held-out material exists, a process may run.
    assert!(block_on(lab.run(&case(), &exec, &full(LOCAL_USER), "before")).is_ok());
    lab.exports().save_case(&held_out()).unwrap();
    assert!(matches!(
        block_on(lab.run(&case(), &exec, &full(LOCAL_USER), "after")),
        Err(EvalError::Case(_))
    ));
    assert!(matches!(
        block_on(lab.run(&held_out(), &exec, &evaluator(), "held-out-exec")),
        Err(EvalError::Case(_))
    ));
}

#[test]
fn off_lists_no_cases_and_similar_case_ids_never_share_a_file() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut dotted = case();
    dotted.id = "a.b".into();
    let mut slashed = case();
    slashed.id = "a/b".into();
    lab.exports().save_case(&dotted).unwrap();
    lab.exports().save_case(&slashed).unwrap();
    assert!(
        lab.exports()
            .list_cases(&full(LOCAL_USER).at(TraceVisibility::Off))
            .unwrap()
            .is_empty()
    );
    let anyone = full(LOCAL_USER);
    assert_eq!(
        lab.exports().open_case(&anyone, "a/b", 1).unwrap().id,
        "a/b"
    );
    assert_eq!(
        lab.exports().open_case(&anyone, "a.b", 1).unwrap().id,
        "a.b"
    );
}

#[test]
fn an_identity_is_computable_from_the_metadata_view_alone() {
    // So it confirms nothing that view withholds: a reader who can see only
    // metadata can already derive it, and a guess about withheld content
    // cannot be checked against it.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let r = run(&lab, &case(), &verbose_policy(), "verbose");
    let metadata = lab
        .exports()
        .open_bundle(
            &lab.store(),
            &TraceAccess::new(LOCAL_USER),
            &r.trace_bundle_id,
        )
        .unwrap();
    let derived = oath_telemetry::trace::TraceBundleId::from_digest(
        &oath_store::artifact::content_digest(
            &serde_json::to_vec(&metadata.identity_form()).unwrap(),
        )
        .to_string(),
    );
    assert_eq!(derived, r.trace_bundle_id);
}

// --------------------------------------------------------------------------------
// The evaluation store
// --------------------------------------------------------------------------------

#[test]
fn the_evaluation_store_indexes_each_run_as_a_metadata_reader_sees_it() {
    // An index that held the verdict as the runner computed it at FULL would
    // answer, to anyone searching history, what the METADATA view withholds. It
    // holds the metadata form, and held-out runs only for a reader whose run
    // covers them.
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let searched = run(&lab, &case(), &verbose_policy(), "verbose");
    let sealed = block_on(lab.run(&held_out(), &baseline(), &evaluator(), "sealed")).unwrap();
    let index = lab.exports().index();

    let nothing = std::collections::BTreeSet::new();
    let entries = index
        .runs(&oath_store::eval::RunQuery::default(), &nothing)
        .unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|e| e.run_id.as_str())
            .collect::<Vec<_>>(),
        [searched.id.as_str()]
    );
    let entry = &entries[0];
    assert_eq!(entry.case_id, "fix-add");
    assert_eq!(entry.variant, "verbose-policy");
    assert_eq!(entry.run_mode, oath_core::eval::RunModeKind::SealedReplay);
    assert!(entry.hard_gates_passed);
    // At FULL the runner decided the critical-context oracle; at METADATA it
    // cannot be told, so the index neither passes nor fails the run on it.
    let decided = searched
        .oracle_results
        .iter()
        .find(|o| o.oracle == Oracle::CriticalContextDelivered)
        .unwrap();
    assert_ne!(decided.verdict, Verdict::Unknown);
    assert!(
        searched
            .oracle_results
            .iter()
            .filter(|o| o.oracle != Oracle::CriticalContextDelivered)
            .all(|o| o.verdict == Verdict::Pass)
    );
    assert_eq!(entry.verdict, Verdict::Unknown);
    assert_eq!(
        index
            .case("fix-add", 1, &nothing)
            .unwrap()
            .map(|c| c.origin),
        Some(oath_core::eval::CaseOrigin::Corpus),
        "a run is kept with the case it ran"
    );

    let covered = std::collections::BTreeSet::from([("fix-add-sealed".to_owned(), 1)]);
    assert!(index.run(sealed.id.as_str(), &nothing).unwrap().is_none());
    assert!(index.run(sealed.id.as_str(), &covered).unwrap().is_some());
}
