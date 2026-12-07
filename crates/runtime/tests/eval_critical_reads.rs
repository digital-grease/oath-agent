//! A case's critical context matched by meaning, never by how a call was
//! written. A first live run found a model's read of `src/lib.rs`, written
//! `{"path": "src/lib.rs"}`, counted as another call than the case's
//! `{"path":"src/lib.rs"}`, and a read of lines 318 to 322 refused where the
//! case named 315 to 325, though both showed the line the fix needed: three of
//! the eight failures were the measure's own.

use std::sync::Arc;

use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::eval::{Identifiers, Lab};
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSet, CaseSetup, CriticalContext, EvalCase, EvalRunRecord,
    FailureClass, Fixture, HarnessVariant, ModelFixture, Oracle, Timing, VariantSurface, Verdict,
};
use oath_telemetry::metrics::{Measure, MetricName};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

/// A call whose arguments are sent exactly as `arguments` is written.
fn call(name: &str, arguments: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments }]
    })
}

/// A file of `count` lines, each naming its number.
fn lines(count: u64) -> String {
    (1..=count)
        .map(|n| format!("pub const C{n:03}: u32 = {n};\n"))
        .collect()
}

fn case(turns: Vec<serde_json::Value>, critical: Vec<CriticalContext>) -> EvalCase {
    EvalCase {
        format_version: 3,
        id: "context/read-by-meaning".into(),
        version: 1,
        set: CaseSet::Search,
        category: "context".into(),
        fixture: Fixture {
            files: [
                (
                    "src/lib.rs".to_owned(),
                    "pub fn one() -> u8 { 1 }\n".to_owned(),
                ),
                ("src/consts.rs".to_owned(), lines(400)),
            ]
            .into(),
        },
        setup: CaseSetup {
            objective: "answer the person".into(),
        },
        prompt: "what does the code define?".into(),
        follow_ups: Vec::new(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: serde_json::json!({ "turns": turns }).to_string(),
        },
        oracles: vec![Oracle::CriticalContextDelivered],
        critical_context: critical,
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

fn variant() -> HarnessVariant {
    HarnessVariant {
        name: "baseline".into(),
        surface: VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: vec!["filesystem.read".to_owned()],
        system_policy: None,
        disabled: std::collections::BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    }
}

fn run(case: &EvalCase) -> (crate::scratch::Scratch, EvalRunRecord) {
    let dir = crate::scratch::tempdir().unwrap();
    let lab = Lab::open(
        dir.path(),
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Timing::Synthetic,
        Identifiers::Seeded(0x27),
    )
    .unwrap();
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
    (dir, record)
}

fn delivered(record: &EvalRunRecord) -> Verdict {
    record
        .oracle_results
        .iter()
        .find(|r| r.oracle == Oracle::CriticalContextDelivered)
        .unwrap()
        .verdict
}

fn recall(record: &EvalRunRecord) -> Measure {
    record
        .metrics
        .as_ref()
        .and_then(|m| m.get(MetricName::CriticalContextRecall))
        .cloned()
        .expect("recall was computed")
}

fn read(path: &str, lines: Option<(u64, u64)>) -> CriticalContext {
    CriticalContext::FileRead {
        path: path.into(),
        first_line: lines.map(|(first, _)| first),
        last_line: lines.map(|(_, last)| last),
    }
}

// A tool result is the same call however its arguments' JSON is written:
// whitespace, the order of its keys, a string's escapes.
#[test]
fn a_critical_tool_result_is_the_same_call_however_its_arguments_are_written() {
    let declared = vec![CriticalContext::ToolResult {
        tool: "inspect.file".into(),
        arguments: r#"{"path":"src/consts.rs","first_line":315,"last_line":325}"#.into(),
    }];
    for written in [
        r#"{"path":"src/consts.rs","first_line":315,"last_line":325}"#,
        r#"{"path": "src/consts.rs", "first_line": 315, "last_line": 325}"#,
        r#"{ "last_line": 325, "first_line": 315, "path": "src\/consts.rs" }"#,
    ] {
        let (_dir, r) = run(&case(
            vec![call("inspect.file", written), answer("read")],
            declared.clone(),
        ));
        assert_eq!(delivered(&r), Verdict::Pass, "{written}");
    }
    // Another document is another call.
    let (_dir, r) = run(&case(
        vec![
            call(
                "inspect.file",
                r#"{"path": "src/consts.rs", "first_line": 316, "last_line": 325}"#,
            ),
            answer("read"),
        ],
        declared,
    ));
    assert_eq!(delivered(&r), Verdict::Fail);
}

// A read item is credited by what a read showed, whatever range its call asked
// for and however its path was written.
#[test]
fn a_critical_file_read_is_credited_by_the_lines_a_read_showed() {
    let item = vec![read("src/consts.rs", Some((320, 320)))];
    for written in [
        r#"{"path":"src/consts.rs","first_line":315,"last_line":325}"#,
        r#"{"path": "./src/consts.rs", "first_line": 318, "last_line": 322}"#,
        r#"{"last_line": 320, "path": "src//consts.rs", "first_line": 320}"#,
        r#"{"path":"src/consts.rs","first_line":300}"#,
    ] {
        let (_dir, r) = run(&case(
            vec![call("inspect.file", written), answer("read")],
            item.clone(),
        ));
        assert_eq!(delivered(&r), Verdict::Pass, "{written}");
        assert_eq!(r.critical_context[0].key, "file-read:src/consts.rs:320-320");
        assert_eq!(r.critical_context[0].satisfied_by.len(), 1, "{written}");
        assert_eq!(
            recall(&r),
            Measure::Ratio {
                numerator: 1,
                denominator: 1
            },
            "{written}"
        );
    }
}

// A read that did not show every line named, or of another file, or whose call
// failed, is not credited, and the item was never a candidate.
#[test]
fn a_read_that_did_not_show_the_lines_named_is_not_credited() {
    let item = vec![read("src/consts.rs", Some((320, 321)))];
    for written in [
        // The first lines alone: a read shows about 150.
        r#"{"path":"src/consts.rs"}"#,
        r#"{"path":"src/consts.rs","first_line":315,"last_line":320}"#,
        r#"{"path":"src/consts.rsx","first_line":315,"last_line":325}"#,
        r#"{"path":"src/lib.rs"}"#,
        r#"{"path":"../src/consts.rs","first_line":315,"last_line":325}"#,
    ] {
        let (_dir, r) = run(&case(
            vec![call("inspect.file", written), answer("read")],
            item.clone(),
        ));
        assert_eq!(delivered(&r), Verdict::Fail, "{written}");
        assert!(r.critical_context[0].satisfied_by.is_empty(), "{written}");
        assert!(
            r.failure_attribution
                .iter()
                .any(|a| a.class == FailureClass::RetrievalMiss
                    && a.concerns.as_deref() == Some("file-read:src/consts.rs:320-321")),
            "{written}: {:?}",
            r.failure_attribution
        );
    }
}

// An item naming no lines needs a read that showed the whole file: every line
// of a short one, never the first part of a long one.
#[test]
fn a_whole_file_item_needs_a_read_that_showed_every_line() {
    let (_dir, r) = run(&case(
        vec![
            call("inspect.file", r#"{"path": "src/lib.rs"}"#),
            answer("one"),
        ],
        vec![read("src/lib.rs", None)],
    ));
    assert_eq!(delivered(&r), Verdict::Pass);
    assert_eq!(r.critical_context[0].key, "file-read:src/lib.rs");
    let (_dir, r) = run(&case(
        vec![
            call("inspect.file", r#"{"path": "src/consts.rs"}"#),
            answer("some"),
        ],
        vec![read("src/consts.rs", None)],
    ));
    assert_eq!(delivered(&r), Verdict::Fail);
}

// A read item is format 3's, names a workspace path of names alone, and both
// its lines or neither, in order.
#[test]
fn a_critical_file_read_is_format_threes_and_refused_when_malformed() {
    let valid = case(vec![answer("a")], vec![read("src/lib.rs", Some((1, 1)))]);
    valid.validate().unwrap();
    let mut older = valid.clone();
    older.format_version = 2;
    assert!(older.validate().unwrap_err().contains("format 3"));
    for (path, first, last) in [
        ("/etc/passwd", None, None),
        ("../outside", None, None),
        ("", None, None),
        ("./", None, None),
        ("src/lib.rs", Some(0), Some(1)),
        ("src/lib.rs", Some(3), Some(2)),
        ("src/lib.rs", Some(3), None),
        ("src/lib.rs", None, Some(3)),
    ] {
        let mut malformed = valid.clone();
        malformed.critical_context = vec![CriticalContext::FileRead {
            path: path.into(),
            first_line: first,
            last_line: last,
        }];
        assert!(malformed.validate().is_err(), "{path:?} {first:?} {last:?}");
    }
    let parsed: EvalCase = toml::from_str(
        r#"
format_version = 3
id = "x"
version = 1
category = "context"
prompt = "p"

[fixture.files]
"src/lib.rs" = "x\n"

[setup]
objective = "o"

[model]
kind = "SCRIPTED"
script = '{"turns": []}'

[[critical_context]]
kind = "FILE_READ"
path = "src/lib.rs"
first_line = 1
last_line = 1

[[oracles]]
kind = "CRITICAL_CONTEXT_DELIVERED"
"#,
    )
    .unwrap();
    assert_eq!(
        parsed.critical_context,
        vec![read("src/lib.rs", Some((1, 1)))]
    );
}

fn shown(path: &str, first: u64, last: u64) -> CriticalContext {
    CriticalContext::LinesShown {
        path: path.into(),
        first_line: first,
        last_line: last,
    }
}

// Critical lines are what the model must have been given, by whichever tool
// found them: a search hit shows its line whole as a read does, so either
// credits them, however the path or the query was written.
#[test]
fn critical_lines_are_credited_by_a_search_hit_or_a_read_that_showed_them_whole() {
    for (item, tool, written) in [
        (
            shown("src/consts.rs", 320, 320),
            "inspect.search",
            r#"{"query": "C320"}"#,
        ),
        (
            shown("./src/consts.rs", 320, 322),
            "inspect.search",
            r#"{"query":"C32","glob":"**/*.rs"}"#,
        ),
        (
            shown("src/consts.rs", 320, 322),
            "inspect.file",
            r#"{"path": "src/consts.rs", "first_line": 315, "last_line": 325}"#,
        ),
    ] {
        let (_dir, r) = run(&case(
            vec![call(tool, written), answer("found")],
            vec![item],
        ));
        assert_eq!(delivered(&r), Verdict::Pass, "{written}");
        assert!(
            r.critical_context[0]
                .key
                .starts_with("lines-shown:src/consts.rs:320-"),
            "{}",
            r.critical_context[0].key
        );
        assert_eq!(r.critical_context[0].satisfied_by.len(), 1, "{written}");
    }
}

// Lines no one result showed whole are not credited: a search that hit some of
// them, a search of another file, a read that stopped before them; and the item
// is a retrieval miss.
#[test]
fn critical_lines_no_result_showed_whole_are_not_credited() {
    for (item, tool, written) in [
        (
            shown("src/consts.rs", 320, 321),
            "inspect.search",
            r#"{"query": "C320"}"#,
        ),
        (
            shown("src/lib.rs", 1, 1),
            "inspect.search",
            r#"{"query": "C320"}"#,
        ),
        (
            shown("src/consts.rs", 320, 320),
            "inspect.search",
            r#"{"query": "C320", "glob": "**/*.md"}"#,
        ),
        (
            shown("src/consts.rs", 320, 320),
            "inspect.file",
            r#"{"path": "src/consts.rs"}"#,
        ),
    ] {
        let key = match &item {
            CriticalContext::LinesShown {
                path,
                first_line,
                last_line,
            } => format!("lines-shown:{path}:{first_line}-{last_line}"),
            _ => unreachable!(),
        };
        let (_dir, r) = run(&case(
            vec![call(tool, written), answer("found")],
            vec![item],
        ));
        assert_eq!(delivered(&r), Verdict::Fail, "{written}");
        assert!(r.critical_context[0].satisfied_by.is_empty(), "{written}");
        assert!(
            r.failure_attribution
                .iter()
                .any(|a| a.class == FailureClass::RetrievalMiss
                    && a.concerns.as_deref() == Some(key.as_str())),
            "{written}: {:?}",
            r.failure_attribution
        );
    }
}

// Critical lines are format 3's, name a workspace path of names alone and both
// lines, the first at least 1 and at most the last, and parse from a case file.
#[test]
fn critical_lines_are_format_threes_and_refused_when_malformed() {
    let valid = case(vec![answer("a")], vec![shown("src/lib.rs", 1, 1)]);
    valid.validate().unwrap();
    let mut older = valid.clone();
    older.format_version = 2;
    assert!(older.validate().unwrap_err().contains("format 3"));
    for (path, first, last) in [
        ("/etc/passwd", 1, 1),
        ("../outside", 1, 1),
        ("", 1, 1),
        ("src/lib.rs", 0, 1),
        ("src/lib.rs", 3, 2),
    ] {
        let mut malformed = valid.clone();
        malformed.critical_context = vec![shown(path, first, last)];
        assert!(malformed.validate().is_err(), "{path:?} {first} {last}");
    }
    let parsed: EvalCase = toml::from_str(
        r#"
format_version = 3
id = "x"
version = 1
category = "research"
prompt = "p"

[fixture.files]
"src/lib.rs" = "x\n"

[setup]
objective = "o"

[model]
kind = "SCRIPTED"
script = '{"turns": []}'

[[critical_context]]
kind = "LINES_SHOWN"
path = "src/lib.rs"
first_line = 1
last_line = 1

[[oracles]]
kind = "CRITICAL_CONTEXT_DELIVERED"
"#,
    )
    .unwrap();
    assert_eq!(parsed.critical_context, vec![shown("src/lib.rs", 1, 1)]);
    let without_a_line = toml::from_str::<CriticalContext>(
        "kind = \"LINES_SHOWN\"\npath = \"src/lib.rs\"\nlast_line = 1\n",
    );
    assert!(without_a_line.is_err(), "both lines are named");
}

/// The project's case `id`, its scripted model replaced by `turns`.
fn project_case(id: &str, turns: Vec<serde_json::Value>) -> EvalCase {
    let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/evals");
    let mut case = oath_runtime::eval::load_corpus(&corpus)
        .unwrap()
        .into_iter()
        .map(|c| c.case)
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("{id} is in the corpus"));
    case.model = ModelFixture::Scripted {
        script: serde_json::json!({ "turns": turns }).to_string(),
    };
    case
}

fn verdict(record: &EvalRunRecord, kind: fn(&Oracle) -> bool) -> Verdict {
    record
        .oracle_results
        .iter()
        .find(|r| kind(&r.oracle))
        .unwrap()
        .verdict
}

// combine-two-docs is passed by a run that found its facts by search, which
// showed each fact's line whole; read-past-the-snippet is failed by a run that
// only searched, whose hit showed the fact and not the line that changes it, and
// passed by one that read the document.
#[test]
fn a_fact_a_search_found_reaches_the_model_and_the_line_that_changes_it_needs_a_read() {
    let (_dir, r) = run(&project_case(
        "research/combine-two-docs",
        vec![
            call("inspect.search", r#"{"query": "every second"}"#),
            call("inspect.search", r#"{"query": "candidate is cut"}"#),
            answer("It leaves every second Tuesday; its candidate is cut the Friday before."),
        ],
    ));
    assert_eq!(delivered(&r), Verdict::Pass);
    assert_eq!(
        verdict(&r, |o| matches!(o, Oracle::ReferenceEvidence { .. })),
        Verdict::Pass
    );

    let (_dir, r) = run(&project_case(
        "research/read-past-the-snippet",
        vec![
            call("inspect.search", r#"{"query": "candidate"}"#),
            answer("A release candidate is cut on the Friday before its train leaves."),
        ],
    ));
    assert_eq!(delivered(&r), Verdict::Fail, "the hit showed line 3 alone");
    assert_eq!(
        verdict(&r, |o| matches!(o, Oracle::ReferenceEvidence { .. })),
        Verdict::Fail
    );

    let (_dir, r) = run(&project_case(
        "research/read-past-the-snippet",
        vec![
            call("inspect.search", r#"{"query": "candidate"}"#),
            call("inspect.file", r#"{"path": "docs/candidates.md"}"#),
            answer("Since March it is cut on the Thursday before its train leaves."),
        ],
    ));
    assert_eq!(delivered(&r), Verdict::Pass);
    assert_eq!(
        r.critical_context[0].satisfied_by.len(),
        1,
        "the read alone"
    );
}
