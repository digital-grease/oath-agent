//! An answer that did not come whole, in a turn: one its provider goes on with
//! is one answer over two calls; one it does not, or whose call failed part
//! way, is kept as far as it got and gone on from; and what a model says as it
//! works is kept apart from what it answers.

use std::sync::Arc;

use oath_core::event::{CutBy, DomainEvent, EventEnvelope, TransientEvent};
use oath_core::ids::{InvocationId, SessionId};
use oath_core::inference::{InferenceInvocation, InvocationStatus, RetryReason};
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::budget::TurnLimits;
use oath_runtime::live::RetryTiming;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime, TurnOutcome,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

struct Lab {
    _dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    runtime: InProcessSessionRuntime,
}

impl Lab {
    fn new(turns: Value) -> Self {
        Self::within(turns, TurnLimits::default())
    }

    fn within(turns: Value, limits: TurnLimits) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(workspace.join("a.py"), "x = 1\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let script = json!({ "turns": turns }).to_string();
        let config = RuntimeConfig::new(&workspace, ModelSource::Scripted { script })
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_limits(limits)
            .with_retry_timing(RetryTiming {
                backoff: [std::time::Duration::ZERO; 2],
                longest_wait: std::time::Duration::from_secs(30),
                patience: Some(std::time::Duration::ZERO),
            });
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts,
            clock,
            config,
        )
        .unwrap();
        Self {
            _dir: dir,
            db,
            writer,
            runtime,
        }
    }

    async fn turn(&self) -> (SessionId, TurnOutcome) {
        let session = self.runtime.create_session("write it").await.unwrap();
        let outcome = self
            .runtime
            .prompt(session, "write the file", Cancellation::new())
            .await
            .unwrap();
        (session, outcome)
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    /// Each assistant message, its text and what cut it off.
    fn messages(&self, session: SessionId) -> Vec<(String, Option<CutBy>)> {
        self.events(session)
            .into_iter()
            .filter_map(|event| match event.payload {
                DomainEvent::AssistantMessageCompleted(message) => {
                    Some((said(&message.content), message.cut()))
                }
                _ => None,
            })
            .collect()
    }

    /// Each call as it was recorded, in the order they started.
    fn calls(&self, session: SessionId) -> Vec<InferenceInvocation> {
        let ids: Vec<InvocationId> = self
            .events(session)
            .into_iter()
            .filter_map(|event| match event.payload {
                DomainEvent::InferenceInvocationStarted(started) => Some(started.invocation_id),
                _ => None,
            })
            .collect();
        ids.into_iter()
            .map(|id| {
                oath_store::repository::inference::get_invocation(&self.db.reader().unwrap(), id)
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }

    /// Which calls another went on with, as their completions say.
    fn gone_on_with(&self, session: SessionId) -> Vec<InvocationId> {
        self.events(session)
            .into_iter()
            .filter_map(|event| match event.payload {
                DomainEvent::InferenceInvocationCompleted(done) if done.goes_on => {
                    Some(done.invocation_id)
                }
                _ => None,
            })
            .collect()
    }

    /// The sources of what the turn's last call was given.
    fn last_given(&self, outcome: &TurnOutcome) -> Vec<String> {
        oath_store::repository::inference::list_manifests_for_turn(
            &self.db.reader().unwrap(),
            outcome.turn_id,
        )
        .unwrap()
        .pop()
        .unwrap()
        .selected_fragments
        .into_iter()
        .map(|fragment| fragment.source_ref)
        .collect()
    }
}

/// What is held inline, or as much of what is stored as its reference says.
fn said(content: &oath_core::event::ContentRef) -> String {
    match content {
        oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
        oath_core::event::ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

fn text(text: &str) -> Value {
    json!({ "kind": "ASSISTANT_TEXT", "text": text })
}

fn reads(id: &str) -> Value {
    json!({ "kind": "TOOL_CALL", "call_id": id, "name": "inspect.file",
            "arguments": json!({ "path": "a.py" }).to_string() })
}

fn answers(finish: &str, items: Value) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": finish, "items": items })
}

/// An answer of `items` cut off, which its provider goes on with.
fn cut(items: Value) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "LENGTH", "items": items, "goes_on": true })
}

fn fails(class: &str) -> Value {
    json!({ "kind": "FAIL", "class": class, "message": "not now" })
}

// An answer its provider cut off and goes on with is one answer: the calls that
// wrote it are of one route and one context, the later naming the earlier, its
// message is one and whole, the calls it ends in run, and each piece of it is
// shown once.
#[tokio::test]
async fn an_answer_gone_on_with_is_one_answer_over_two_calls() {
    let lab = Lab::new(json!([
        cut(json!([text("Reading ")])),
        answers("TOOL_CALL", json!([text("the file."), reads("1")])),
        answers("STOP", json!([text("Done.")])),
    ]));
    let mut transient = lab.writer.subscribe_transient();
    let (session, outcome) = lab.turn().await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(outcome.model_calls, 3);
    assert_eq!(
        lab.messages(session),
        [
            ("Reading the file.".to_owned(), None),
            ("Done.".to_owned(), None)
        ]
    );
    let calls = lab.calls(session);
    assert_eq!(calls[1].continues_invocation_id, Some(calls[0].id));
    assert_eq!(calls[1].route_decision_id, calls[0].route_decision_id);
    assert_eq!(calls[1].context_manifest_id, calls[0].context_manifest_id);
    assert_eq!(calls[2].continues_invocation_id, None);
    assert_eq!(lab.gone_on_with(session), [calls[0].id]);
    let ran = lab
        .events(session)
        .iter()
        .filter(|event| matches!(event.payload, DomainEvent::OperationCompleted(_)))
        .count();
    assert_eq!(ran, 1, "the call the rest of it made");
    let mut shown = String::new();
    while let Ok(event) = transient.try_recv() {
        if let TransientEvent::ModelTextDelta(delta) = &*event {
            shown.push_str(&delta.text);
        }
    }
    assert_eq!(shown, "Reading the file.Done.");
}

// A call that goes on with an answer and fails for what passes by itself is made
// again with the same, a retry of its own that still goes on with the first.
#[tokio::test]
async fn going_on_is_tried_again_where_what_failed_it_passes() {
    let lab = Lab::new(json!([
        cut(json!([text("one ")])),
        fails("PROVIDER_INTERNAL"),
        answers("STOP", json!([text("two")])),
    ]));
    let (session, outcome) = lab.turn().await;
    assert_eq!(outcome.assistant_message.as_deref(), Some("one two"));
    let calls = lab.calls(session);
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[1].status, InvocationStatus::Failed);
    for call in &calls[1..] {
        assert_eq!(call.continues_invocation_id, Some(calls[0].id));
    }
    assert_eq!(calls[2].retry_of_invocation_id, Some(calls[1].id));
    assert_eq!(calls[2].retry_reason, Some(RetryReason::ProviderInternal));
}

// Where its provider will not go on after all, the answer is cut off: what there
// is of it is its message, marked, and the model is asked to go on.
#[tokio::test]
async fn an_answer_its_provider_will_not_go_on_with_is_kept_as_far_as_it_got() {
    let lab = Lab::new(json!([
        cut(json!([text("one ")])),
        fails("INVALID_REQUEST"),
        answers("STOP", json!([text("two")])),
    ]));
    let (session, outcome) = lab.turn().await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(
        lab.messages(session),
        [
            ("one ".to_owned(), Some(CutBy::OutputLimit)),
            ("two".to_owned(), None)
        ]
    );
    assert!(
        lab.last_given(&outcome)
            .iter()
            .any(|source| source == "host.answer_cut_off")
    );
    assert_eq!(lab.calls(session)[2].continues_invocation_id, None);
}

// Going on is a call as any other to the turn's limits: where they admit no
// more, the answer is kept as far as it got, and the limit is what stopped the
// turn.
#[tokio::test]
async fn a_turns_limits_hold_going_on_as_they_hold_any_call() {
    let mut limits = TurnLimits::default();
    limits.resources.max_calls = Some(1);
    let lab = Lab::within(
        json!([
            cut(json!([text("one ")])),
            answers("STOP", json!([text("two")]))
        ]),
        limits,
    );
    let (session, outcome) = lab.turn().await;
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted);
    assert_eq!(outcome.model_calls, 1);
    assert_eq!(
        lab.messages(session),
        [("one ".to_owned(), Some(CutBy::OutputLimit))]
    );
    assert!(lab.gone_on_with(session).is_empty());
}

// What had arrived of an answer whose call failed part way is kept and gone on
// from where there is much of it, and written again where there is little.
#[tokio::test]
async fn an_answer_lost_part_way_is_gone_on_from_where_much_of_it_had_arrived() {
    let long = "A line of a long answer.\n".repeat(120);
    for (arrived, kept) in [(long.as_str(), true), ("A line.", false)] {
        let lab = Lab::new(json!([
            { "kind": "PARTIAL_THEN_FAIL", "items": [text(arrived)], "class": "NETWORK",
              "message": "the stream ended", "billed": "UNKNOWN" },
            answers("STOP", json!([text("the rest")])),
        ]));
        let (session, outcome) = lab.turn().await;
        assert_eq!(outcome.assistant_message.as_deref(), Some("the rest"));
        let messages = lab.messages(session);
        assert_eq!(messages.len(), if kept { 2 } else { 1 });
        let given = lab.last_given(&outcome);
        assert_eq!(
            given.iter().any(|source| source == "host.answer_lost"),
            kept,
            "{given:?}"
        );
        if kept {
            assert_eq!(messages[0].1, Some(CutBy::CallFailed));
        }
    }
}

// What a model writes for its person as it works is recorded as that: no
// message, nothing a later turn is shown among what was said, and no answer, so
// an answer that is only that has another call follow it.
#[tokio::test]
async fn what_a_model_writes_as_it_works_is_no_answer_and_no_message() {
    let progress = |text: &str| json!({ "kind": "PROGRESS", "text": text });
    let lab = Lab::new(json!([
        answers(
            "TOOL_CALL",
            json!([progress("Reading it first."), reads("1")])
        ),
        answers("STOP", json!([progress("Now I will answer.")])),
        answers("STOP", json!([text("It is one line.")])),
    ]));
    let (session, outcome) = lab.turn().await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("It is one line."),
        "{:?}",
        outcome.failure
    );
    let written: Vec<String> = lab
        .events(session)
        .into_iter()
        .filter_map(|event| match event.payload {
            DomainEvent::AssistantProgressRecorded(recorded) => Some(said(&recorded.content)),
            _ => None,
        })
        .collect();
    assert_eq!(written, ["Reading it first.", "Now I will answer."]);
    assert_eq!(
        lab.messages(session),
        [("It is one line.".to_owned(), None)]
    );
    assert!(
        lab.last_given(&outcome)
            .iter()
            .any(|source| source == "host.answer_only_progress")
    );
    let tail = oath_runtime::situation::transcript_tail(
        &oath_store::SqliteEventStore::from_writer(&lab.writer),
        session,
        None,
    )
    .unwrap();
    assert!(!format!("{tail:?}").contains("Reading it first"));

    let mut without_end: Vec<Value> = (0..4)
        .map(|_| answers("STOP", json!([progress("Still at it.")])))
        .collect();
    without_end.push(answers("STOP", json!([text("never asked")])));
    let lab = Lab::new(Value::Array(without_end));
    let (_, outcome) = lab.turn().await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert_eq!(outcome.model_calls, 4);
}

// What a model says beside its calls stands with those calls in the turn that
// made them, so the opening of its next call is the last one's, and is among
// what was said in the turn after.
#[tokio::test]
async fn what_a_model_says_beside_its_calls_stands_with_them_until_the_turn_ends() {
    let lab = Lab::new(json!([
        answers("TOOL_CALL", json!([text("Reading it."), reads("1")])),
        answers("TOOL_CALL", json!([text("Once more."), reads("2")])),
        answers("STOP", json!([text("Done.")])),
        answers("STOP", json!([text("Nothing more.")])),
    ]));
    let (session, outcome) = lab.turn().await;
    let given: Vec<Vec<String>> = oath_store::repository::inference::list_manifests_for_turn(
        &lab.db.reader().unwrap(),
        outcome.turn_id,
    )
    .unwrap()
    .into_iter()
    .map(|manifest| {
        manifest
            .selected_fragments
            .into_iter()
            .map(|fragment| fragment.source_ref)
            .collect()
    })
    .collect();
    let with = |call: usize, source: &str| {
        given[call]
            .iter()
            .filter(|held| held.starts_with(source))
            .count()
    };
    assert_eq!(with(1, "session:said/"), 1);
    assert_eq!(with(2, "session:said/"), 2);
    let apart = |call: usize| -> Vec<&String> {
        given[call]
            .iter()
            .filter(|held| !held.starts_with("session:said/") && !held.starts_with("operation:"))
            .collect()
    };
    assert_eq!(apart(0), apart(1), "nothing before the calls changed");
    assert_eq!(apart(1), apart(2));

    let next = lab
        .runtime
        .prompt(session, "and then?", Cancellation::new())
        .await
        .unwrap();
    let given = lab.last_given(&next);
    assert!(given.iter().any(|held| held == "session:transcript"));
    assert!(!given.iter().any(|held| held.starts_with("session:said/")));
}
