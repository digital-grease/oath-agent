//! What a turn used, on its `turn.completed`, and why a cancelled one
//! ended, through real sessions on the scripted model, which declares no price.

use std::sync::Arc;

use oath_core::event::{DomainEvent, TurnCompleted};
use oath_core::session::{LoopOutcome, Priced};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Lab {
    _dir: crate::scratch::Scratch,
    writer: Arc<EventWriter>,
    runtime: InProcessSessionRuntime,
}

impl Lab {
    fn new(turns: &[serde_json::Value]) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("work")).unwrap();
        std::fs::write(dir.path().join("work/notes.txt"), "two files\n").unwrap();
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
        let config = RuntimeConfig::new(
            dir.path().join("work"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap();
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
            writer,
            runtime,
        }
    }

    /// Every turn's end, in order.
    fn ends(&self) -> Vec<TurnCompleted> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::TurnCompleted(done) => Some(done),
                _ => None,
            })
            .collect()
    }
}

fn said(text: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

fn listed() -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": serde_json::json!({ "path": "notes.txt" }).to_string() }]
    })
}

// Each turn's end carries what that turn used, summed over its own invocations
// and no other turn's: its tokens, no cost and `UNPRICED` for a deployment that
// declares no price, never a cost of zero, and the last call's input against
// its route's window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_turns_end_carries_its_own_usage_unpriced_never_zero() {
    let lab = Lab::new(&[listed(), said("two files"), said("still two")]);
    let session = lab.runtime.create_session("work").await.unwrap();
    for prompt in ["what is here?", "and now?"] {
        let outcome = lab
            .runtime
            .prompt(session, prompt, Cancellation::new())
            .await
            .unwrap();
        assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    }
    let ends = lab.ends();
    assert_eq!(ends.len(), 2, "{ends:?}");
    let first = ends[0].usage.clone().expect("the first turn's usage");
    let second = ends[1].usage.clone().expect("the second turn's usage");
    assert_eq!((first.invocations, second.invocations), (2, 1));
    for usage in [&first, &second] {
        assert!(
            usage.input_tokens > 0 && usage.output_tokens > 0,
            "{usage:?}"
        );
        assert_eq!(usage.priced, Priced::Unpriced);
        assert_eq!(usage.cost_micros, None, "no cost, never a cost of zero");
        let fill = usage.context.expect("the window's fill");
        assert!(fill.context_limit > 0 && fill.input_tokens > 0, "{fill:?}");
        assert!(usage.validate().is_ok());
    }
    assert!(
        first.input_tokens > first.context.unwrap().input_tokens,
        "the first turn's two calls are summed, the fill is its last's"
    );
    assert!(
        ends.iter().all(|end| end.ending.is_none()),
        "they completed"
    );
}

// A cancelled turn says why in words, and what it used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_turn_says_why_and_what_it_used() {
    let lab = Lab::new(&[said("never sent")]);
    let session = lab.runtime.create_session("work").await.unwrap();
    let cancelled = Cancellation::new();
    cancelled.cancel();
    let outcome = lab
        .runtime
        .prompt(session, "stop at once", cancelled)
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Cancelled);
    let end = lab.ends().pop().expect("the turn ended");
    assert_eq!(
        end.ending.map(|ending| ending.detail).as_deref(),
        Some(oath_runtime::turn::CANCELLED_DETAIL)
    );
    let usage = end.usage.expect("what it used");
    assert_eq!(usage.priced, Priced::Unpriced);
    assert_eq!(usage.cost_micros, None);
}

// A turn cancelled while it waits on its person says why, and what it used
// before it waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_turn_cancelled_while_it_waits_says_why_and_what_it_used() {
    let ask = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "person.ask",
                    "arguments": serde_json::json!({ "question": "Which branch?" }).to_string() }]
    });
    let lab = Lab::new(&[ask]);
    let session = lab.runtime.create_session("work").await.unwrap();
    let outcome = lab
        .runtime
        .prompt(session, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    lab.runtime
        .cancel_waiting(session)
        .await
        .unwrap()
        .expect("a waiting turn cancelled");
    let end = lab.ends().pop().expect("the turn ended");
    assert_eq!(end.outcome, LoopOutcome::Cancelled);
    assert_eq!(
        end.ending.map(|ending| ending.detail).as_deref(),
        Some(oath_runtime::turn::CANCELLED_DETAIL)
    );
    assert_eq!(end.usage.map(|usage| usage.invocations), Some(1));
}
