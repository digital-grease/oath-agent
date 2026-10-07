//! The `history.*` tools.
//!
//! Through real sessions driven by the scripted model, the tool's answer read
//! from its operation's recorded observation: the session's own past is
//! searchable and readable, a tool call's arguments are history, a memory
//! tool's result is shown by identity, another session's events and memory's
//! own are not found, and nothing is read without `history.read`.

use std::sync::Arc;

use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{EventId, SessionId};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Lab {
    dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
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
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    /// A runtime over this lab's store whose model follows `turns`, granted
    /// `capabilities`: a fresh one per phase, as a restarted host would be.
    fn runtime(
        &self,
        turns: &[serde_json::Value],
        capabilities: Vec<&str>,
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .granting(capabilities)
        .unwrap();
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    /// What the last call of `tool` returned, or why it failed.
    fn observed(&self, session: SessionId, tool: &str) -> (bool, String) {
        let events = self.events(session);
        let operation = events
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .expect("the tool was called");
        events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                    Some((true, inline(&c.observation)))
                }
                DomainEvent::OperationFailed(f) if f.operation_id == operation => {
                    Some((false, f.error.clone()))
                }
                _ => None,
            })
            .expect("it finished")
    }

    fn first(&self, session: SessionId, event_type: &str) -> EventId {
        self.events(session)
            .into_iter()
            .find(|e| e.event_type.as_str() == event_type)
            .unwrap()
            .id
    }
}

fn inline(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

async fn say(rt: &InProcessSessionRuntime, session: SessionId, message: &str) {
    rt.prompt(session, message, Cancellation::new())
        .await
        .unwrap();
}

// What an earlier turn said is searchable; a tool call and its arguments are
// history; a memory tool's result is shown by the memories it named, never
// their words.
#[tokio::test]
async fn search_finds_what_was_said_and_shows_a_memory_result_by_identity() {
    let lab = Lab::new();
    let first = lab.runtime(
        &[
            call(
                "memory.search",
                serde_json::json!({ "query": "deploys Tuesdays" }),
            ),
            text("noted"),
        ],
        tool_capabilities(),
    );
    let session = first.create_session("plan the release").await.unwrap();
    say(
        &first,
        session,
        "remember everywhere: deploys go out on Tuesdays",
    )
    .await;

    let result = lab
        .events(session)
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::OperationCompleted(_)))
        .expect("the memory search completed")
        .id;

    let second = lab.runtime(
        &[
            call(
                "history.search",
                serde_json::json!({ "query": "deploys Tuesdays" }),
            ),
            call("history.event", serde_json::json!({ "id": result })),
            text("found it"),
        ],
        tool_capabilities(),
    );
    say(&second, session, "what did I say about deploys?").await;

    let (ok, found) = lab.observed(session, "history.search");
    assert!(ok, "{found}");
    assert!(
        found.contains("user: remember everywhere: deploys go out on Tuesdays"),
        "what was said is history: {found}"
    );
    assert!(
        found.contains("called memory.search with"),
        "the call's arguments are history: {found}"
    );
    assert!(
        !found.contains("operation.completed"),
        "a memory tool's result is not found by the words it held: {found}"
    );
    assert!(
        !found.contains("memory.recalled") && !found.contains("context.compiled"),
        "memory's and the compiler's own events are not history's: {found}"
    );

    let (ok, shown) = lab.observed(session, "history.event");
    assert!(ok, "{shown}");
    assert!(shown.contains("named memory_"), "{shown}");
    assert!(!shown.contains("Tuesdays"), "{shown}");
}

// `history.read` pages the session's events in order from one, and
// `history.event` shows one in full.
#[tokio::test]
async fn read_pages_in_order_and_event_shows_one_in_full() {
    let lab = Lab::new();
    let first = lab.runtime(&[text("hello there")], tool_capabilities());
    let session = first.create_session("say hello").await.unwrap();
    say(&first, session, "hello").await;
    let said = lab.first(session, "session.user_message.received");
    let answered = lab.first(session, "session.assistant_message.completed");

    let second = lab.runtime(
        &[
            call(
                "history.read",
                serde_json::json!({ "from": said, "limit": 3 }),
            ),
            call("history.event", serde_json::json!({ "id": answered })),
            text("done"),
        ],
        tool_capabilities(),
    );
    say(&second, session, "what happened?").await;

    let (ok, read) = lab.observed(session, "history.read");
    assert!(ok, "{read}");
    assert!(
        read.starts_with("3 event(s); continue with history.read from event_"),
        "{read}"
    );
    let first_line = read.lines().nth(1).unwrap();
    assert!(first_line.starts_with(&said.to_string()), "{read}");
    assert!(first_line.contains("user: hello"), "{read}");

    let (ok, event) = lab.observed(session, "history.event");
    assert!(ok, "{event}");
    assert!(
        event.contains("session.assistant_message.completed"),
        "{event}"
    );
    assert!(event.contains("assistant: hello there"), "{event}");
}

// Another session's history is not found, not refused, and a memory event is
// outside the families history shows.
#[tokio::test]
async fn another_sessions_event_and_a_memory_event_are_not_found() {
    let lab = Lab::new();
    let other = lab.runtime(&[text("elsewhere")], tool_capabilities());
    let elsewhere = other.create_session("elsewhere").await.unwrap();
    say(
        &other,
        elsewhere,
        "remember everywhere: the wiki is the source",
    )
    .await;
    let foreign = lab.first(elsewhere, "session.user_message.received");
    let memory_event = lab.first(elsewhere, "memory.curated");

    let rt = lab.runtime(
        &[
            call("history.event", serde_json::json!({ "id": foreign })),
            text("nothing"),
        ],
        tool_capabilities(),
    );
    let session = rt.create_session("here").await.unwrap();
    say(&rt, session, "look").await;
    let (ok, said) = lab.observed(session, "history.event");
    assert!(!ok);
    assert!(said.contains("no event"), "{said}");

    let again = lab.runtime(
        &[
            call("history.event", serde_json::json!({ "id": memory_event })),
            text("nothing"),
        ],
        tool_capabilities(),
    );
    say(&again, elsewhere, "and this one?").await;
    let (ok, said) = lab.observed(elsewhere, "history.event");
    assert!(!ok, "a memory event is not history's to show: {said}");
}

// Without `history.read`, the broker refuses.
#[tokio::test]
async fn without_history_read_the_tools_are_denied() {
    let lab = Lab::new();
    let capabilities: Vec<&str> = tool_capabilities()
        .into_iter()
        .filter(|c| *c != "history.read")
        .collect();
    let rt = lab.runtime(
        &[
            call("history.search", serde_json::json!({ "query": "anything" })),
            text("could not"),
        ],
        capabilities,
    );
    let session = rt.create_session("try").await.unwrap();
    say(&rt, session, "search").await;
    let (ok, said) = lab.observed(session, "history.search");
    assert!(!ok);
    assert!(said.contains("history.read"), "{said}");
}
