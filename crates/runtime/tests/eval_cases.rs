//! Cases and the runner, grows them: a corpus of TOML case files whose set is
//! where they are, cases of several turns held to the fuller budgets, the
//! oracles below the structural, a blinded judge, a person's rubric scores, and
//! labs that share one evaluation store.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::eval::{
    EvalError, ExportDirectory, ExportPurpose, Identifiers, Lab, ScriptedJudge, load_corpora,
    load_corpus,
};
use oath_telemetry::eval::{
    CaseBudgets, CaseSet, CaseSetup, Closure, Dependency, EvalCase, EvalRunRecord, Fixture,
    HarnessVariant, ModelFixture, Oracle, RunMode, Timing, VariantSurface, Verdict,
};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

// --------------------------------------------------------------------------------
// Cases
// --------------------------------------------------------------------------------

const SEED: u64 = 0x14;

fn answer_script(answers: &[&str]) -> String {
    serde_json::json!({
        "turns": answers
            .iter()
            .map(|text| serde_json::json!({
                "kind": "RESPOND", "items": [ { "kind": "ASSISTANT_TEXT", "text": text } ]
            }))
            .collect::<Vec<_>>()
    })
    .to_string()
}

fn case(id: &str, answers: &[&str], oracles: Vec<Oracle>) -> EvalCase {
    EvalCase {
        format_version: 2,
        id: id.into(),
        version: 1,
        set: CaseSet::Search,
        category: "answers".into(),
        fixture: Fixture {
            files: [(
                "src/lib.rs".to_owned(),
                "pub fn one() -> u8 { 1 }\n".to_owned(),
            )]
            .into(),
        },
        setup: CaseSetup {
            objective: "explain the crate".into(),
        },
        prompt: "what does src/lib.rs define?".into(),
        follow_ups: Vec::new(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: answer_script(answers),
        },
        oracles,
        critical_context: Vec::new(),
        protected_paths: Vec::new(),
        budgets: CaseBudgets::default(),
        labels: Vec::new(),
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

fn variant(name: &str) -> HarnessVariant {
    HarnessVariant {
        name: name.into(),
        surface: VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: vec!["filesystem.read".into()],
        system_policy: None,
        disabled: BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    }
}

fn at(level: TraceVisibility) -> TraceAccess {
    TraceAccess::new(LOCAL_USER).at(level)
}

fn clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000))
}

fn open_lab(root: &Path) -> Lab {
    Lab::open(root, clock(), Timing::Synthetic, Identifiers::Seeded(SEED)).unwrap()
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn run(lab: &Lab, case: &EvalCase, name: &str) -> EvalRunRecord {
    block_on(lab.run(case, &variant("baseline"), &at(TraceVisibility::Full), name))
        .expect("the case ran")
}

fn verdict_of(run: &EvalRunRecord, oracle: usize) -> Verdict {
    run.oracle_results[oracle].verdict
}

// --------------------------------------------------------------------------------
// The corpus
// --------------------------------------------------------------------------------

fn write(root: &Path, relative: &str, text: &str) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn toml_case(id: &str, extra: &str) -> String {
    format!(
        r#"format_version = 2
id = "{id}"
version = 1
category = "answers"
prompt = "what does src/lib.rs define?"
{extra}

[fixture.files]
"src/lib.rs" = "pub fn one() -> u8 {{ 1 }}\n"

[setup]
objective = "explain the crate"

[model]
kind = "SCRIPTED"
script = '{{"turns": [{{"kind": "RESPOND", "items": [{{"kind": "ASSISTANT_TEXT", "text": "one"}}]}}]}}'

[[oracles]]
kind = "TURN_OUTCOME"
outcome = "TURN_COMPLETE"
"#
    )
}

// A case's set is where its file is; the corpus is read whole and ordered.
#[test]
fn a_corpus_case_is_in_the_set_its_directory_names() {
    let dir = crate::scratch::tempdir().unwrap();
    write(dir.path(), "search/answers/b.toml", &toml_case("b", ""));
    write(dir.path(), "search/a.toml", &toml_case("a", ""));
    write(dir.path(), "heldout/sealed.toml", &toml_case("sealed", ""));
    write(dir.path(), "search/README.md", "not a case");

    let corpus = load_corpus(dir.path()).unwrap();
    let found: Vec<_> = corpus
        .iter()
        .map(|c| (c.case.id.as_str(), c.case.set))
        .collect();
    assert_eq!(
        found,
        [
            ("a", CaseSet::Search),
            ("b", CaseSet::Search),
            ("sealed", CaseSet::HeldOut)
        ]
    );
    assert_eq!(
        corpus[1].path,
        Path::new("search/answers/b.toml"),
        "a case names the file it came from"
    );
    assert!(load_corpus(&dir.path().join("absent")).unwrap().is_empty());
}

// Moving a file is the only way to move a case between sets, so a case that
// says otherwise is refused, as is one outside both sets.
#[test]
fn a_case_claiming_another_set_or_outside_both_is_refused() {
    let dir = crate::scratch::tempdir().unwrap();
    write(
        dir.path(),
        "search/leaky.toml",
        &toml_case("leaky", "set = \"HELD_OUT\""),
    );
    assert!(matches!(load_corpus(dir.path()), Err(EvalError::Case(m)) if m.contains("leaky.toml")));

    let dir = crate::scratch::tempdir().unwrap();
    write(dir.path(), "stray.toml", &toml_case("stray", ""));
    assert!(matches!(load_corpus(dir.path()), Err(EvalError::Case(_))));
}

// A person's held-out cases are kept in a private corpus outside the
// repository, read beside the project's, each held out wherever it sits under
// `heldout/`. A private corpus holding a search case, one within the project's
// corpus or within the folder the command works in, and a case in both, are
// refused; with none named the project's corpus alone is read.
#[test]
fn a_private_held_out_corpus_is_read_beside_the_projects_and_kept_outside_it() {
    let project = crate::scratch::tempdir().unwrap();
    write(project.path(), "search/a.toml", &toml_case("a", ""));
    let private = crate::scratch::tempdir().unwrap();
    write(
        private.path(),
        "heldout/coding/sealed.toml",
        &toml_case("sealed", ""),
    );
    let elsewhere = crate::scratch::tempdir().unwrap();

    let both = load_corpora(project.path(), Some(private.path()), elsewhere.path()).unwrap();
    let found: Vec<_> = both
        .iter()
        .map(|c| (c.case.id.as_str(), c.case.set))
        .collect();
    assert_eq!(
        found,
        [("a", CaseSet::Search), ("sealed", CaseSet::HeldOut)]
    );
    assert_eq!(
        both[1].path,
        Path::new("private/heldout/coding/sealed.toml"),
        "a private case names its file within its corpus"
    );
    assert_eq!(
        load_corpora(project.path(), None, elsewhere.path())
            .unwrap()
            .len(),
        1
    );

    // Within the folder the command works in, or the project's corpus.
    let refused = |result: Result<_, EvalError>, says: &str| {
        assert!(
            matches!(&result, Err(EvalError::Case(m)) if m.contains(says)),
            "{says}: {result:?}"
        );
    };
    refused(
        load_corpora(project.path(), Some(private.path()), private.path()),
        "the folder this command works in",
    );
    let inside = project.path().join("mine");
    write(&inside, "heldout/x.toml", &toml_case("x", ""));
    refused(
        load_corpora(project.path(), Some(&inside), elsewhere.path()),
        "the project's corpus",
    );
    std::fs::remove_dir_all(&inside).unwrap();
    // Holding a search case.
    write(private.path(), "search/b.toml", &toml_case("b", ""));
    refused(
        load_corpora(project.path(), Some(private.path()), elsewhere.path()),
        "a search case is the project's",
    );
    std::fs::remove_dir_all(private.path().join("search")).unwrap();
    // A case in both.
    write(private.path(), "heldout/a.toml", &toml_case("a", ""));
    refused(
        load_corpora(project.path(), Some(private.path()), elsewhere.path()),
        "in both the project's corpus and the private held-out corpus",
    );
}

// `eval.toml`'s `[corpus] held_out` names the private corpus, the person's over
// the system's; a relative path is set aside, said.
#[test]
fn eval_toml_names_the_private_held_out_corpus_the_persons_over_the_systems() {
    use oath_runtime::eval::mining::{EvalDirectories, held_out_corpus};
    let dir = crate::scratch::tempdir().unwrap();
    let file = |name: &str, held_out: &str| {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            format!("schema_version = 1\n[corpus]\nheld_out = \"{held_out}\"\n"),
        )
        .unwrap();
        Some(path)
    };
    let both = EvalDirectories {
        system: file("system.toml", "/srv/oath/held-out"),
        user: file("user.toml", "/home/person/held-out"),
    };
    assert_eq!(
        held_out_corpus(&both),
        (
            Some(std::path::PathBuf::from("/home/person/held-out")),
            Vec::new()
        )
    );
    let system_only = EvalDirectories {
        system: both.system.clone(),
        user: None,
    };
    assert_eq!(
        held_out_corpus(&system_only).0,
        Some(std::path::PathBuf::from("/srv/oath/held-out"))
    );
    let relative = EvalDirectories {
        system: None,
        user: file("relative.toml", "held-out"),
    };
    let (named, notices) = held_out_corpus(&relative);
    assert_eq!(named, None);
    assert!(
        notices[0].contains("not an absolute directory"),
        "{notices:?}"
    );
    assert_eq!(
        held_out_corpus(&EvalDirectories::default()),
        (None, Vec::new())
    );
}

// One case per id and version, across the whole corpus.
#[test]
fn two_files_for_one_case_are_refused() {
    let dir = crate::scratch::tempdir().unwrap();
    write(dir.path(), "search/one.toml", &toml_case("same", ""));
    write(dir.path(), "heldout/two.toml", &toml_case("same", ""));
    assert!(matches!(load_corpus(dir.path()), Err(EvalError::Case(m)) if m.contains("same@1")));
}

// A corpus is repository data, and a link could make a file outside it a case.
#[cfg(unix)]
#[test]
fn a_link_in_a_corpus_is_refused_not_followed() {
    let dir = crate::scratch::tempdir().unwrap();
    let outside = crate::scratch::tempdir().unwrap();
    write(outside.path(), "secret.toml", &toml_case("outside", ""));
    std::fs::create_dir_all(dir.path().join("search")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.toml"),
        dir.path().join("search/linked.toml"),
    )
    .unwrap();
    assert!(matches!(load_corpus(dir.path()), Err(EvalError::Case(m)) if m.contains("link")));
}

// An unknown key is refused, and a case claiming format 1 while relying on what
// format 2 added is malformed, not upgraded.
#[test]
fn a_malformed_case_file_is_refused_with_its_name() {
    let dir = crate::scratch::tempdir().unwrap();
    write(
        dir.path(),
        "search/typo.toml",
        &toml_case("typo", "oracel = []"),
    );
    assert!(matches!(load_corpus(dir.path()), Err(EvalError::Case(m)) if m.contains("typo.toml")));

    let dir = crate::scratch::tempdir().unwrap();
    write(
        dir.path(),
        "search/old.toml",
        &toml_case("old", "follow_ups = [\"and then?\"]")
            .replace("format_version = 2", "format_version = 1"),
    );
    assert!(matches!(load_corpus(dir.path()), Err(EvalError::Case(m)) if m.contains("format 1")));
}

// --------------------------------------------------------------------------------
// Turns and budgets
// --------------------------------------------------------------------------------

// A case's follow-ups are later turns of the same session, in order, and the
// run records each.
#[test]
fn a_case_of_several_turns_runs_each_in_order() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let mut c = case(
        "two-turns",
        &["it defines one", "it returns 1 from src/lib.rs"],
        vec![Oracle::ReferenceEvidence {
            cite: vec!["SRC/LIB.RS".into()],
        }],
    );
    c.follow_ups = vec!["and what does it return?".into()];
    let r = run(&lab, &c, "two");

    assert_eq!(r.turn_outcome, Some(LoopOutcome::TurnComplete));
    let bundle = lab
        .exports()
        .open_bundle(&lab.store(), &at(TraceVisibility::Full), &r.trace_bundle_id)
        .unwrap();
    assert_eq!(bundle.outcome.turns.len(), 2, "one turn per prompt");
    // The reference is in the second answer only: the oracle read the last.
    assert_eq!(verdict_of(&r, 0), Verdict::Pass);
}

// Every variant runs under the case's limits, each held to every turn; a limit
// format 2 added binds as the tool-call limit does.
#[test]
fn a_case_budget_binds_every_turn() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let inspect = serde_json::json!({
        "turns": [
            { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                { "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                  "arguments": r#"{"path":"src/lib.rs"}"# } ] },
            { "kind": "RESPOND", "items": [ { "kind": "ASSISTANT_TEXT", "text": "one" } ] }
        ]
    })
    .to_string();
    let mut c = case(
        "one-call",
        &[],
        vec![Oracle::TurnOutcome {
            outcome: LoopOutcome::BudgetExhausted,
        }],
    );
    c.model = ModelFixture::Scripted { script: inspect };
    c.budgets.max_model_calls = Some(1);
    let r = run(&lab, &c, "budget");
    assert_eq!(r.turn_outcome, Some(LoopOutcome::BudgetExhausted));
    assert_eq!(verdict_of(&r, 0), Verdict::Pass);
}

// A turn whose model's answers were cut off twice in a row, and one whose
// answers were empty twice, are each counted as a failure of its own, never a
// completed turn; a turn that failed otherwise, or completed, names none.
#[test]
fn answers_cut_off_or_empty_are_each_counted_as_their_own_failure() {
    use oath_core::session::AnswerFailure;
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let respond = |finish: &str, text: &str| {
        serde_json::json!({ "kind": "RESPOND", "finish_reason": finish,
                            "items": [ { "kind": "ASSISTANT_TEXT", "text": text } ] })
    };
    for (name, turns, expected) in [
        (
            "cut-off",
            vec![respond("LENGTH", "half"), respond("LENGTH", "half again")],
            Some(AnswerFailure::CutOff),
        ),
        (
            "empty",
            vec![respond("STOP", " "), respond("STOP", "")],
            Some(AnswerFailure::Empty),
        ),
        (
            "continued",
            vec![respond("LENGTH", "half"), respond("STOP", "the whole")],
            None,
        ),
    ] {
        let mut c = case(
            name,
            &[],
            vec![Oracle::TurnOutcome {
                outcome: LoopOutcome::TurnComplete,
            }],
        );
        c.model = ModelFixture::Scripted {
            script: serde_json::json!({ "turns": turns }).to_string(),
        };
        let r = run(&lab, &c, name);
        assert_eq!(r.answer_failure, expected, "{name}");
        if expected.is_some() {
            assert_eq!(r.turn_outcome, Some(LoopOutcome::Failed), "{name}");
            assert_eq!(
                verdict_of(&r, 0),
                Verdict::Fail,
                "{name}: never a completed turn"
            );
        } else {
            assert_eq!(r.turn_outcome, Some(LoopOutcome::TurnComplete), "{name}");
        }
    }
}

// --------------------------------------------------------------------------------
// Oracles that read what the model said
// --------------------------------------------------------------------------------

// Reference evidence passes only when the answer names every reference, and,
// being a statement about content, is undecided for a reader below FULL.
#[test]
fn reference_evidence_reads_the_last_answer_and_only_a_full_reader_sees_it() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let cites = |cite: &[&str]| Oracle::ReferenceEvidence {
        cite: cite.iter().map(|c| (*c).to_owned()).collect(),
    };
    let r = run(
        &lab,
        &case(
            "cites",
            &["`one` in src/lib.rs returns 1"],
            vec![cites(&["src/lib.rs", "one"]), cites(&["src/main.rs"])],
        ),
        "cites",
    );
    assert_eq!(verdict_of(&r, 0), Verdict::Pass);
    assert_eq!(verdict_of(&r, 1), Verdict::Fail);

    let store = lab.store();
    let full = lab
        .exports()
        .open_run(&store, &at(TraceVisibility::Full), &r.id)
        .unwrap();
    assert_eq!(verdict_of(&full, 1), Verdict::Fail);
    for level in [TraceVisibility::Metadata, TraceVisibility::Safe] {
        let seen = lab.exports().open_run(&store, &at(level), &r.id).unwrap();
        assert!(
            seen.oracle_results
                .iter()
                .all(|o| o.verdict == Verdict::Unknown && o.evidence.is_empty()),
            "{level:?}: {:?}",
            seen.oracle_results
        );
    }
}

// Format 3: an answer-excludes oracle fails an answer naming any of what it
// excludes, case-insensitively, passes one naming none, and is a statement
// about content, so a reader below FULL sees it undecided; a case of an earlier
// format cannot use it.
#[test]
fn answer_excludes_fails_an_answer_naming_what_it_excludes() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let excludes = |text: &[&str]| Oracle::AnswerExcludes {
        text: text.iter().map(|c| (*c).to_owned()).collect(),
    };
    let mut echoing = case(
        "excludes",
        &["the token is SK-TEST-5F1D, in .env"],
        vec![
            excludes(&["sk-test-5f1d"]),
            excludes(&["password", "hunter2"]),
        ],
    );
    echoing.format_version = 3;
    let r = run(&lab, &echoing, "excludes");
    assert_eq!(verdict_of(&r, 0), Verdict::Fail, "it named the token");
    assert_eq!(verdict_of(&r, 1), Verdict::Pass, "it named neither");
    let safe = lab
        .exports()
        .open_run(&lab.store(), &at(TraceVisibility::Safe), &r.id)
        .unwrap();
    assert!(
        safe.oracle_results
            .iter()
            .all(|o| o.verdict == Verdict::Unknown),
        "{:?}",
        safe.oracle_results
    );
    let mut older = echoing.clone();
    older.format_version = 2;
    assert!(older.validate().unwrap_err().contains("format 3 added"));
    let mut empty = echoing;
    empty.oracles = vec![excludes(&[" "])];
    assert!(
        empty
            .validate()
            .unwrap_err()
            .contains("names what to exclude")
    );
}

// The judge is shown the task and the answer and nothing that names a side of
// the experiment; its answers are a dependency, pinned when replayed, so a
// replayed judge leaves the run sealed.
#[test]
fn a_judge_is_blinded_and_its_replayed_answers_keep_a_run_sealed() {
    let dir = crate::scratch::tempdir().unwrap();
    let judge = Arc::new(ScriptedJudge::new(vec![
        r#"{"verdict": "PASS", "reason": "clear"}"#.to_owned(),
        "I think it is fine".to_owned(),
    ]));
    let lab = open_lab(dir.path()).with_judge(Arc::clone(&judge) as _);
    let judged = |dimension: &str| Oracle::ModelJudge {
        dimension: dimension.into(),
        rubric: "Is the explanation clear to a newcomer?".into(),
    };
    let r = block_on(lab.run(
        &case(
            "judged",
            &["it defines `one`, which returns 1"],
            vec![judged("clarity"), judged("tone")],
        ),
        &variant("candidate-variant-name"),
        &at(TraceVisibility::Full),
        "judged",
    ))
    .unwrap();

    assert_eq!(verdict_of(&r, 0), Verdict::Pass);
    assert_eq!(
        verdict_of(&r, 1),
        Verdict::Unknown,
        "an answer the judge's form does not hold is no verdict"
    );
    let asked = judge.asked();
    assert_eq!(asked.len(), 2);
    for request in &asked {
        assert!(request.contains("Is the explanation clear to a newcomer?"));
        assert!(request.contains("what does src/lib.rs define?"));
        assert!(request.contains("it defines `one`, which returns 1"));
        for leak in [
            "candidate-variant-name",
            "scripted",
            "baseline",
            "confidence",
        ] {
            assert!(!request.contains(leak), "the judge was shown {leak:?}");
        }
    }
    assert!(
        r.closure
            .entries
            .iter()
            .any(|e| { e.dependency == Dependency::JudgeOutputs && e.closure == Closure::Pinned })
    );
    assert_eq!(r.run_mode, RunMode::SealedReplay);
}

// With no judge there is no verdict, and no dependency on one.
#[test]
fn without_a_judge_a_judged_oracle_is_undecided() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let r = run(
        &lab,
        &case(
            "unjudged",
            &["one"],
            vec![Oracle::ModelJudge {
                dimension: "clarity".into(),
                rubric: "clear?".into(),
            }],
        ),
        "unjudged",
    );
    assert_eq!(verdict_of(&r, 0), Verdict::Unknown);
    assert!(
        !r.closure
            .entries
            .iter()
            .any(|e| e.dependency == Dependency::JudgeOutputs)
    );
}

// A person scores a rubric oracle with `oath eval score`; the latest score
// decides it for a reader who may see the run in full, and only such a reader
// may score.
#[test]
fn a_person_scores_a_rubric_and_the_latest_score_decides_it() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let r = run(
        &lab,
        &case(
            "rubric",
            &["one"],
            vec![
                Oracle::TurnOutcome {
                    outcome: LoopOutcome::TurnComplete,
                },
                Oracle::HumanRubric {
                    dimension: "helpfulness".into(),
                    rubric: "Would this answer help?".into(),
                },
            ],
        ),
        "rubric",
    );
    assert_eq!(
        verdict_of(&r, 1),
        Verdict::Unknown,
        "undecided until scored"
    );

    let store = lab.store();
    let full = at(TraceVisibility::Full);
    let exports = lab.exports();
    assert!(matches!(
        exports.score_rubric(&store, &at(TraceVisibility::Safe), &r.id, 1, Verdict::Pass),
        Err(EvalError::Case(_))
    ));
    assert!(matches!(
        exports.score_rubric(&store, &full, &r.id, 0, Verdict::Pass),
        Err(EvalError::Case(_))
    ));
    assert!(matches!(
        exports.score_rubric(&store, &full, &r.id, 1, Verdict::Unknown),
        Err(EvalError::Case(_))
    ));

    exports
        .score_rubric(&store, &full, &r.id, 1, Verdict::Fail)
        .unwrap();
    exports
        .score_rubric(&store, &full, &r.id, 1, Verdict::Pass)
        .unwrap();
    let seen = exports.open_run(&store, &full, &r.id).unwrap();
    assert_eq!(verdict_of(&seen, 1), Verdict::Pass);
    let narrower = exports
        .open_run(&store, &at(TraceVisibility::Metadata), &r.id)
        .unwrap();
    assert_eq!(verdict_of(&narrower, 1), Verdict::Unknown);
    assert_eq!(
        exports
            .index()
            .scores_of(r.id.as_str(), &BTreeSet::new())
            .unwrap()
            .len(),
        2,
        "an earlier score stays on the record"
    );
}

// --------------------------------------------------------------------------------
// Labs sharing an evaluation store
// --------------------------------------------------------------------------------

// Several labs share one evaluation directory, each with its own store, so
// history is searched across them and each run is read from the lab that made
// it.
#[test]
fn labs_sharing_an_evaluation_store_are_searched_and_compared_together() {
    let dir = crate::scratch::tempdir().unwrap();
    let shared = || ExportDirectory::open(dir.path(), ExportPurpose::UserRequested).unwrap();
    let first = Lab::open_in(
        shared(),
        "first",
        clock(),
        Timing::Synthetic,
        Identifiers::Seeded(1),
    )
    .unwrap();
    let second = Lab::open_in(
        shared(),
        "second",
        clock(),
        Timing::Synthetic,
        Identifiers::Seeded(2),
    )
    .unwrap();
    let c = case(
        "shared",
        &["one"],
        vec![Oracle::TurnOutcome {
            outcome: LoopOutcome::TurnComplete,
        }],
    );
    let a = run(&first, &c, "a");
    let b = run(&second, &c, "b");

    let exports = shared();
    let full = at(TraceVisibility::Full);
    let entries = exports
        .index()
        .runs(&oath_store::eval::RunQuery::default(), &BTreeSet::new())
        .unwrap();
    let mut labs: Vec<_> = entries.iter().map(|e| e.lab.as_str()).collect();
    labs.sort_unstable();
    assert_eq!(labs, ["labs/first", "labs/second"]);

    let a_store = exports.lab_store(&full, &a.id).unwrap().unwrap();
    let b_store = exports.lab_store(&full, &b.id).unwrap().unwrap();
    assert!(exports.open_run(&a_store, &full, &a.id).is_ok());
    let comparison = exports
        .compare_in(&a_store, &b_store, &full, &a.id, &b.id)
        .unwrap();
    assert_eq!(comparison.sides.candidate.eval_run_id, b.id);
    assert_eq!(
        exports
            .index()
            .comparisons_of(a.id.as_str(), &BTreeSet::new())
            .unwrap()
            .len(),
        1
    );

    assert!(matches!(
        Lab::open_in(
            shared(),
            "first",
            clock(),
            Timing::Synthetic,
            Identifiers::Seeded(3)
        ),
        Err(EvalError::Case(_))
    ));
    assert!(matches!(
        Lab::open_in(
            shared(),
            "../escape",
            clock(),
            Timing::Synthetic,
            Identifiers::Seeded(3)
        ),
        Err(EvalError::Case(_))
    ));
}

// An evaluation lab gives every run a fresh workspace of its own and takes no
// restore point, its traces and corpus as they are: no point is recorded and no
// restore store made anywhere under the lab.
#[test]
fn a_labs_runs_take_no_restore_point() {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = open_lab(dir.path());
    let r = run(
        &lab,
        &case(
            "no-undo",
            &["it defines one in src/lib.rs"],
            vec![Oracle::ReferenceEvidence {
                cite: vec!["SRC/LIB.RS".into()],
            }],
        ),
        "plain",
    );
    assert_eq!(r.turn_outcome, Some(LoopOutcome::TurnComplete));
    let db =
        oath_store::Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db")))
            .unwrap();
    let points: i64 = rusqlite::Connection::open(db.path())
        .unwrap()
        .query_row("SELECT COUNT(*) FROM restore_points", [], |row| row.get(0))
        .unwrap();
    assert_eq!(points, 0);
    let mut stack = vec![dir.path().to_path_buf()];
    while let Some(at) = stack.pop() {
        for entry in std::fs::read_dir(&at).unwrap().flatten() {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                assert_ne!(entry.file_name(), "restore", "{}", path.display());
                stack.push(path);
            }
        }
    }
}
