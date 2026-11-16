//! Production trace mining: a daily pass over every session's metadata
//! recording what each query finds once; a query whose findings recur drafted
//! by the eval agent, `evaluator@1`, reading production through `history.mine`
//! alone, or from the query alone; and the person's acceptance filling a case
//! from the session it names, through the secret gate.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::event::DomainEvent;
use oath_core::mining::{DraftAuthor, DraftDecision, MiningQuery};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_runtime::eval::mining::{
    self, Drafter, EvalAgent, EvalBudget, EvalDirectories, MiningSource,
};
use oath_runtime::eval::{
    EvalError, ExportDirectory, ExportPurpose, Identifiers, Lab, ReadOnlyStore,
};
use oath_store::EventStore as _;
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSet, CaseSetup, EvalCase, Fixture, HarnessVariant, ModelFixture,
    Oracle, Timing, VariantSurface, Verdict,
};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

const READ: &str = r#"{"path":"src/lib.rs"}"#;

fn read() -> serde_json::Value {
    reading(READ)
}

/// An answer reading the file `arguments` name.
fn reading(arguments: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": arguments }]
    })
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

/// A session that reads the same file seven times, and then a long one
/// before it answers: its last context is mostly what the long one
/// returned. A read the same as one before it is said to be unchanged
/// rather than repeated, so the seven alone would not be most of a context.
fn rereading(id: &str) -> EvalCase {
    let mut turns: Vec<serde_json::Value> = (0..7).map(|_| read()).collect();
    turns.push(reading(r#"{"path":"src/long.rs"}"#));
    turns.push(answer("it adds"));
    EvalCase {
        format_version: 2,
        id: id.into(),
        version: 1,
        set: CaseSet::Search,
        category: "tools".into(),
        fixture: Fixture {
            files: [
                (
                    "src/lib.rs".to_owned(),
                    "pub fn add(a: u8, b: u8) -> u8 { a + b }\n".to_owned(),
                ),
                (
                    "src/long.rs".to_owned(),
                    "// a line of the fixture, so that one read is most of a context\n".repeat(48),
                ),
            ]
            .into(),
        },
        setup: CaseSetup {
            objective: "explain add".into(),
        },
        prompt: format!("what does add do? ({id})"),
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

/// A person's store in `dir` holding `sessions` sessions that each reread
/// one file.
fn production(dir: &Path, sessions: usize) -> ReadOnlyStore {
    let lab = Lab::open(dir, clock(), Timing::Synthetic, Identifiers::Seeded(0x11)).unwrap();
    for n in 0..sessions {
        let record = block_on(lab.run(
            &rereading(&format!("reread-{n}")),
            &variant(),
            &full(),
            &format!("run-{n}"),
        ))
        .expect("the session ran");
        assert_eq!(record.oracle_results[0].verdict, Verdict::Pass);
    }
    ReadOnlyStore::open_lab(dir).unwrap()
}

fn exports(dir: &Path) -> ExportDirectory {
    ExportDirectory::open(dir, ExportPurpose::UserRequested).unwrap()
}

// A pass reads every session's metadata, records each finding once by a digest
// of its subject, and moves its watermark; a pass with nothing new records
// nothing new.
#[test]
fn a_pass_records_each_finding_once_and_moves_its_watermark() {
    let prod = crate::scratch::tempdir().unwrap();
    let eval = crate::scratch::tempdir().unwrap();
    let production = production(prod.path(), 2);
    let exports = exports(eval.path());
    let now = clock().now();
    assert!(mining::due(&exports, now).unwrap());

    let pass = mining::mine(&production, &exports, clock().as_ref()).unwrap();
    assert_eq!(pass.run.sessions, 2);
    // Each session read the file seven times, and its last context was
    // mostly what those reads returned: two queries, in each session.
    assert_eq!(pass.added, 4);
    let findings = exports.index().findings(None).unwrap();
    let reads: Vec<_> = findings
        .iter()
        .filter(|f| f.query == MiningQuery::RepeatedFileRead)
        .collect();
    assert_eq!(reads.len(), 2);
    assert!(
        reads
            .iter()
            .all(|f| f.count == 7 && f.threshold == 6 && f.event_ids.len() == 7)
    );
    assert!(
        findings
            .iter()
            .filter(|f| f.query == MiningQuery::ToolOutputDominatesContext)
            .all(|f| f.count > 50)
    );
    // A finding names no path, no argument and no fingerprint: its subject
    // is in its identity's digest alone.
    let row = serde_json::to_string(&findings).unwrap();
    assert!(
        !row.contains("src/lib.rs") && !row.contains("blake3:"),
        "{row}"
    );
    assert!(!mining::due(&exports, now).unwrap());

    let again = mining::mine(&production, &exports, clock().as_ref()).unwrap();
    assert_eq!((again.run.sessions, again.added), (0, 0));
    assert_eq!(again.run.watermark, pass.run.watermark);
}

// A query recurring in three sessions is drafted; with no model to ask, from
// the query alone, saying why; a draft holds references and no content.
#[test]
fn a_recurring_query_is_drafted_from_the_query_alone_without_a_model() {
    let prod = crate::scratch::tempdir().unwrap();
    let eval = crate::scratch::tempdir().unwrap();
    let production = Arc::new(production(prod.path(), 3));
    let exports = exports(eval.path());
    mining::mine(&production, &exports, clock().as_ref()).unwrap();

    let drafter = Drafter::Skeleton("no deployment is declared".into());
    let drafts = block_on(mining::draft_recurring(
        &exports,
        Arc::clone(&production),
        &drafter,
        clock(),
    ))
    .unwrap();
    // Both queries recur, each in three sessions.
    assert_eq!(drafts.len(), 2);
    let draft = drafts
        .iter()
        .find(|d| d.query == MiningQuery::RepeatedFileRead)
        .unwrap();
    assert_eq!(draft.author, DraftAuthor::Skeleton);
    assert_eq!(draft.finding_ids.len(), 3);
    assert_eq!(draft.spent_micros, 0);
    let body = exports.load_draft(&draft.draft_id).unwrap();
    assert_eq!(body.note.as_deref(), Some("no deployment is declared"));
    let text = serde_json::to_string(&body).unwrap();
    assert!(!text.contains("what does add do"), "{text}");

    // Drafted findings are not drafted again.
    let again = block_on(mining::draft_recurring(
        &exports,
        Arc::clone(&production),
        &drafter,
        clock(),
    ))
    .unwrap();
    assert!(again.is_empty());
}

// The eval agent reads production through `history.mine` alone, sees metadata
// only, and drafts by naming one of its findings; an answer that is not a draft
// leaves a skeleton saying why.
#[test]
fn the_eval_agent_drafts_from_metadata_through_history_mine() {
    let prod = crate::scratch::tempdir().unwrap();
    let eval = crate::scratch::tempdir().unwrap();
    let production = Arc::new(production(prod.path(), 3));
    let exports = exports(eval.path());
    mining::mine(&production, &exports, clock().as_ref()).unwrap();
    let findings = exports.index().findings(None).unwrap();
    // A repeated read's, the query drafted first: the answer below drafts
    // from one.
    let exemplar = &findings
        .iter()
        .find(|f| f.query == MiningQuery::RepeatedFileRead)
        .unwrap()
        .finding_id;

    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
            { "kind": "TOOL_CALL", "call_id": "1", "name": "history.mine", "arguments": "{}" } ] },
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
            { "kind": "TOOL_CALL", "call_id": "2", "name": "history.mine",
              "arguments": serde_json::json!({ "finding": exemplar }).to_string() } ] },
        answer(&serde_json::json!({
            "exemplar": exemplar,
            "category": "tools",
            "objective": "A task should not read the same file seven times.",
            "summary": "Three sessions each read one file seven times in one turn."
        }).to_string()),
    ]});
    let agent = Drafter::Agent(Box::new(EvalAgent {
        source: oath_runtime::ModelSource::Scripted {
            script: script.to_string(),
        },
        policy: oath_runtime::policy_files::PolicyDirectories::none(),
        resolver: None,
        bound_micros: 0,
        left_micros: None,
    }));
    let drafts = block_on(mining::draft_recurring(
        &exports,
        Arc::clone(&production),
        &agent,
        clock(),
    ))
    .unwrap();
    assert_eq!(drafts[0].author, DraftAuthor::EvalAgent);
    let body = exports.load_draft(&drafts[0].draft_id).unwrap();
    assert_eq!(&body.exemplar, exemplar);
    assert_eq!(body.category, "tools");

    // The mining lab's own ledger: what history.mine showed it, which
    // names the tool and the outcomes, and nothing the session said.
    let lab =
        ReadOnlyStore::open_lab(&eval.path().join("mining").join(&drafts[0].draft_id)).unwrap();
    let lab_events = lab
        .events()
        .read(&oath_store::EventQuery::default())
        .unwrap();
    let completed = lab_events
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::OperationCompleted(_)))
        .count();
    assert_eq!(
        completed, 2,
        "both history.mine calls were authorized and ran"
    );
    let text = lab_events
        .iter()
        .map(|e| serde_json::to_string(&e.payload).unwrap())
        .collect::<String>();
    assert!(
        !text.contains("what does add do"),
        "no prompt reached the agent"
    );
    // What it was shown names the session's tools and what it was denied,
    // as its descriptor says. The seven reads and the long one.
    assert!(text.contains("inspect.file 8 completed"), "{text}");
    assert!(text.contains("denied: nothing"), "{text}");
}

// Content enters a case only when the person accepts a draft: the session's
// prompt and its model's recorded answers, through the secret gate; the case is
// the person's own, origin MINED, and replays as the session ran; a draft is
// decided once.
#[test]
fn accepting_a_draft_fills_a_case_from_its_session_that_replays() {
    let prod = crate::scratch::tempdir().unwrap();
    let eval = crate::scratch::tempdir().unwrap();
    let production = Arc::new(production(prod.path(), 3));
    let exports = exports(eval.path());
    mining::mine(&production, &exports, clock().as_ref()).unwrap();
    let drafts = block_on(mining::draft_recurring(
        &exports,
        Arc::clone(&production),
        &Drafter::Skeleton("none".into()),
        clock(),
    ))
    .unwrap();
    let draft = &drafts[0].draft_id;

    let case = mining::accept(&exports, &production, draft, LOCAL_USER, clock().now()).unwrap();
    assert!(
        case.prompt.starts_with("what does add do?"),
        "{}",
        case.prompt
    );
    assert!(case.labels.contains(&"mined".to_owned()));
    let (_, decision) = exports.index().draft(draft).unwrap().unwrap();
    let decision = decision.unwrap();
    assert_eq!(decision.decision, DraftDecision::Accepted);
    assert_eq!(decision.case_id.as_deref(), Some(case.id.as_str()));
    let again = mining::accept(&exports, &production, draft, LOCAL_USER, clock().now());
    assert!(matches!(again, Err(EvalError::Case(_))), "{again:?}");
    assert!(mining::reject(&exports, draft, LOCAL_USER, clock().now()).is_err());

    // It replays: the recorded reads and answer, in a new lab, with the
    // file the session read given back as its fixture.
    let mut replay = case.clone();
    replay.fixture = rereading("x").fixture;
    let lab_dir = crate::scratch::tempdir().unwrap();
    let lab = Lab::open(
        lab_dir.path(),
        clock(),
        Timing::Synthetic,
        Identifiers::Seeded(3),
    )
    .unwrap();
    let record = block_on(lab.run(&replay, &variant(), &full(), "replay")).unwrap();
    assert_eq!(record.oracle_results[0].verdict, Verdict::Pass);
    assert_eq!(
        record
            .metrics
            .as_ref()
            .and_then(|m| m.get(oath_telemetry::metrics::MetricName::ToolCalls))
            .cloned(),
        // The seven reads, and the long one before the answer.
        Some(oath_telemetry::metrics::Measure::Count { value: 8 })
    );
}

// `history.mine` is the host's to give, to its eval agent: no person's grant
// names it, and a person's session is not offered it.
#[test]
fn history_mine_is_granted_by_the_host_alone() {
    let refused = oath_runtime::RuntimeConfig::new(
        "/tmp",
        oath_runtime::ModelSource::Scripted {
            script: "{\"turns\":[]}".into(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(["history.mine"]);
    assert!(
        matches!(&refused, Err(oath_runtime::RuntimeError::Configuration(why)) if why.contains("only by the host")),
        "{refused:?}"
    );
    let _ = MiningSource::descriptor();
    let (budget, notices) = EvalBudget::load(&EvalDirectories::default());
    assert_eq!(budget, EvalBudget::default());
    assert!(notices.is_empty());
}

fn later(seconds: i128) -> Arc<dyn Clock> {
    Arc::new(FixedClock::new(
        Timestamp::from_unix_nanos(1_800_000_000_000_000_000 + seconds * 1_000_000_000).unwrap(),
        1_000_000,
    ))
}

// A session that recalled a memory, mined while the memory was current, is read
// again when a person later corrects it, so the recall is found to have rested
// on something no longer true, though the session itself never ran again.
#[test]
fn a_memory_corrected_after_its_session_went_quiet_is_still_found() {
    let prod = crate::scratch::tempdir().unwrap();
    let eval = crate::scratch::tempdir().unwrap();
    let mut recalling = rereading("recalls");
    recalling.prompt = "how do we run the tests with nextest?".into();
    recalling.model = ModelFixture::Scripted {
        script: serde_json::json!({ "turns": [answer("with cargo nextest")] }).to_string(),
    };
    recalling.seeds.memories = vec![oath_telemetry::eval::SeedMemory {
        key: "runner".into(),
        content: "the tests run with cargo nextest".into(),
        r#type: oath_core::memory::MemoryType::Fact,
        scope: oath_core::memory::ScopeAnswer::Project,
        corrects: None,
    }];
    let lab = Lab::open(
        prod.path(),
        clock(),
        Timing::Synthetic,
        Identifiers::Seeded(0x12),
    )
    .unwrap();
    block_on(lab.run(&recalling, &variant(), &full(), "recall")).expect("the session ran");
    drop(lab);
    let production = ReadOnlyStore::open_lab(prod.path()).unwrap();
    let (session, memory) = production
        .events()
        .read(&oath_store::EventQuery::default())
        .unwrap()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::MemoryRecalled(r) if !r.selected.is_empty() => {
                Some((e.session_id.unwrap(), r.selected[0]))
            }
            _ => None,
        })
        .expect("the session recalled its seed");
    let exports = exports(eval.path());
    let contradicted = |exports: &ExportDirectory| {
        exports
            .index()
            .findings(Some(MiningQuery::RecalledThenContradicted))
            .unwrap()
    };
    mining::mine(&production, &exports, later(10).as_ref()).unwrap();
    assert!(
        contradicted(&exports).is_empty(),
        "still current when mined"
    );

    // The person corrects it, outside any session.
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            prod.path().join(oath_store::paths::DATABASE_FILE),
        ))
        .unwrap(),
    );
    let host_clock = later(20);
    let writer = Arc::new(oath_store::EventWriter::new(
        Arc::clone(&db),
        Arc::clone(&host_clock),
        64,
    ));
    let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
        oath_store::artifact::LocalCasArtifactStore::open(
            prod.path().join(oath_store::paths::ARTIFACT_DIR),
            Arc::clone(&db),
            Arc::clone(&host_clock),
        )
        .unwrap(),
    );
    let host = oath_runtime::memory::MemoryHost::new(db, writer, artifacts, host_clock);
    let origin = oath_runtime::memory::Origin::person(
        LOCAL_USER,
        host.session_origin(session).unwrap().project,
    );
    host.correct(&origin, memory, "the tests run with cargo test")
        .unwrap();

    let pass = mining::mine(&production, &exports, later(30).as_ref()).unwrap();
    assert_eq!(pass.run.sessions, 1, "the quiet session was read again");
    let found = contradicted(&exports);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].session_id, session.to_string());
}

// Each draft is held to what is left of the month's evaluation budget, not only
// the first, so a pass finding many recurring queries never spends past the
// month: a draft the budget has no room for is a skeleton saying so, and the
// agent is never asked.
#[test]
fn a_draft_the_budget_has_no_room_for_is_a_skeleton_and_costs_nothing() {
    let prod = crate::scratch::tempdir().unwrap();
    let eval = crate::scratch::tempdir().unwrap();
    let production = Arc::new(production(prod.path(), 3));
    let exports = exports(eval.path());
    mining::mine(&production, &exports, clock().as_ref()).unwrap();
    let agent = Drafter::Agent(Box::new(EvalAgent {
        source: oath_runtime::ModelSource::Scripted {
            script: serde_json::json!({ "turns": [] }).to_string(),
        },
        policy: oath_runtime::policy_files::PolicyDirectories::none(),
        resolver: None,
        bound_micros: 5,
        left_micros: Some(4),
    }));
    let drafts = block_on(mining::draft_recurring(
        &exports,
        Arc::clone(&production),
        &agent,
        clock(),
    ))
    .unwrap();
    assert_eq!(drafts.len(), 2, "both recurring queries are still drafted");
    for draft in &drafts {
        assert_eq!(draft.author, DraftAuthor::Skeleton);
        assert_eq!(draft.spent_micros, 0);
        let body = exports.load_draft(&draft.draft_id).unwrap();
        assert!(
            body.note
                .as_deref()
                .is_some_and(|n| n.contains("no room for another draft")),
            "{body:?}"
        );
        assert!(
            !eval.path().join("mining").join(&draft.draft_id).exists(),
            "the agent was never run"
        );
    }
    assert_eq!(
        exports
            .index()
            .evaluation_spent_since(Timestamp::UNIX_EPOCH)
            .unwrap(),
        0
    );
}

/// A clock that does `then`, once, the `nth` time it is read: a person's
/// act landing at a known point of a pass. A pass reads its clock when it
/// begins and again once it has read every session, just before it writes
/// what it found.
struct Interleaved {
    inner: Arc<dyn Clock>,
    reads: std::sync::atomic::AtomicUsize,
    nth: usize,
    then: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl std::fmt::Debug for Interleaved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interleaved").finish_non_exhaustive()
    }
}

impl Clock for Interleaved {
    fn now(&self) -> Timestamp {
        let read = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if read == self.nth
            && let Some(then) = self.then.lock().unwrap().take()
        {
            then();
        }
        self.inner.now()
    }
}

// (found by its sweep): a session deleted while a pass is reading it, its
// deletion committed and its evaluation copies forgotten after the pass read it
// and before the pass wrote what it found, leaves no finding behind, though
// nothing is left queued for a later start to remove; the other session's
// findings are kept.
#[test]
fn a_session_deleted_while_a_pass_reads_it_leaves_no_finding_of_it() {
    let prod = crate::scratch::tempdir().unwrap();
    let state = crate::scratch::tempdir().unwrap();
    let production = production(prod.path(), 2);
    let eval_dir = state.path().join(mining::EVAL_DIR);
    let exports = exports(&eval_dir);
    let mut sessions: Vec<oath_core::ids::SessionId> = production
        .events()
        .read(&oath_store::EventQuery::default())
        .unwrap()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::SessionCreated(created) => Some(created.session_id),
            _ => None,
        })
        .collect();
    sessions.dedup();
    assert_eq!(sessions.len(), 2);
    let (doomed, survivor) = (sessions[0], sessions[1]);

    // The person's host, deleting the session as `oath session delete`
    // does: the commit, then what it left to finish, the evaluation
    // store's copies among it.
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            prod.path().join(oath_store::paths::DATABASE_FILE),
        ))
        .unwrap(),
    );
    let writer = oath_store::EventWriter::new(Arc::clone(&db), clock(), 64);
    let artifacts = oath_store::artifact::LocalCasArtifactStore::open(
        prod.path().join(oath_store::paths::ARTIFACT_DIR),
        Arc::clone(&db),
        clock(),
    )
    .unwrap();
    let person = oath_store::repository::session::get(&db.reader().unwrap(), doomed)
        .unwrap()
        .unwrap()
        .principal_id;
    let deleted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let delete = {
        let (deleted, state_dir) = (Arc::clone(&deleted), state.path().to_owned());
        move || {
            writer
                .delete_session(doomed, person, &|authority, evidence, retracted| {
                    oath_cognition::memory::confidence::from_evidence(
                        authority, evidence, 0, retracted,
                    )
                })
                .unwrap();
            oath_runtime::session::finish_deletions(&db, &artifacts, &state_dir);
            assert!(
                oath_store::deletion::pending_evaluations(&db.reader().unwrap())
                    .unwrap()
                    .is_empty(),
                "the deletion's forgetting is done, and nothing is left queued"
            );
            deleted.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    };
    let interleaved = Interleaved {
        inner: clock(),
        reads: std::sync::atomic::AtomicUsize::new(0),
        nth: 2,
        then: std::sync::Mutex::new(Some(Box::new(delete))),
    };

    let pass = mining::mine(&production, &exports, &interleaved).unwrap();
    assert!(
        deleted.load(std::sync::atomic::Ordering::SeqCst),
        "the deletion landed after the pass read both sessions"
    );
    assert_eq!(pass.run.sessions, 2, "the pass read the deleted session");
    let findings = exports.index().findings(None).unwrap();
    assert!(
        findings.iter().all(|f| f.session_id != doomed.to_string()),
        "{findings:?}"
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.session_id == survivor.to_string())
            .count(),
        2,
        "the other session's findings are kept"
    );
    assert_eq!(pass.added, 2, "and only they are counted");
}
