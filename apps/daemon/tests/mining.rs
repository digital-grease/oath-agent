//! Production trace mining while the daemon serves: a pass over the data
//! directory it serves records what recurs, drafts a case for it, and tells
//! every connected client how many drafts wait for the person, as a notice with
//! no cursor, since a draft is an evaluation record and never an event.

use crate::common;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use common::{Harness, wait_for};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_daemon::MiningSchedule;
use oath_protocol::event_name::PublicEvent;
use oath_runtime::eval::mining::{EvalDirectories, MiningSettings};
use oath_runtime::eval::{Identifiers, Lab};
use oath_runtime::policy_files::PolicyDirectories;
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSet, CaseSetup, EvalCase, Fixture, HarnessVariant, ModelFixture,
    Oracle, Timing, VariantSurface,
};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

const ANSWER: &str =
    r#"{"turns":[{"kind":"RESPOND","items":[{"kind":"ASSISTANT_TEXT","text":"ok"}]}]}"#;

/// A session that reads the same file seven times before it answers.
fn rereading(id: &str) -> EvalCase {
    let read = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": r#"{"path":"src/lib.rs"}"# }]
    });
    let mut turns: Vec<serde_json::Value> = (0..7).map(|_| read.clone()).collect();
    turns.push(serde_json::json!({
        "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": "it adds" }]
    }));
    EvalCase {
        format_version: 2,
        id: id.into(),
        version: 1,
        set: CaseSet::Search,
        category: "tools".into(),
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

/// Three sessions in `data`, each rereading one file: enough for the query
/// to recur.
async fn production(data: &Path) {
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(
        Timestamp::from_unix_nanos(1_800_000_000_000_000_000).unwrap(),
        1_000_000,
    ));
    let lab = Lab::open(data, clock, Timing::Synthetic, Identifiers::Seeded(0x11)).unwrap();
    let variant = HarnessVariant {
        name: "whole".into(),
        surface: VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: vec!["filesystem.read".into()],
        system_policy: None,
        disabled: BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    };
    let access = TraceAccess::new(LOCAL_USER).at(TraceVisibility::Full);
    for n in 0..3 {
        lab.run(
            &rereading(&format!("reread-{n}")),
            &variant,
            &access,
            &format!("run-{n}"),
        )
        .await
        .expect("the session ran");
    }
}

// The daemon's scheduled pass finds the recurring query in the sessions it
// serves, drafts it with no model declared, and a connected client is told how
// many drafts wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_while_serving_drafts_what_recurs_and_tells_each_client() {
    let dir = crate::common::tempdir().unwrap();
    let data = dir.path().join("data");
    production(&data).await;

    let harness = Harness::start_over(dir, ANSWER).await;
    let (_client, mut events) = harness.client().await;
    let config = crate::common::tempdir().unwrap();
    let schedule = MiningSchedule {
        every: std::time::Duration::from_secs(3600),
        data_dir: harness.data_dir(),
        settings: MiningSettings {
            eval: EvalDirectories::default(),
            models: oath_extensions::ExtensionDirectories {
                system: None,
                user: Some(config.path().to_path_buf()),
                project: false,
            },
            policy: PolicyDirectories::none(),
            resolver: None,
        },
    };

    let done = harness
        .daemon
        .mine_once(&schedule, true)
        .await
        .expect("the pass ran");
    let pass = done.pass.expect("a forced pass ran");
    assert!(pass.run.sessions >= 3, "{:?}", pass.run);
    assert!(!done.drafts.is_empty(), "a recurring query was drafted");
    assert_eq!(done.waiting, done.drafts.len());

    let notice = wait_for(&mut events, |frame| {
        frame.event == PublicEvent::EvalDraftsWaiting
    })
    .await;
    assert_eq!(notice.cursor, None, "a draft is never an event");
    assert_eq!(notice.session_id, None);
    assert_eq!(notice.data["waiting"], done.waiting);

    // A second pass with nothing new drafts nothing and tells no one.
    let again = harness.daemon.mine_once(&schedule, true).await.unwrap();
    assert!(again.drafts.is_empty());
    assert_eq!(again.waiting, done.waiting);
}
