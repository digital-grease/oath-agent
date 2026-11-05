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
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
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
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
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
        self.observed_all(session, tool)
            .pop()
            .expect("the tool was called")
    }

    /// What every call of `tool` returned, or why it failed, in order.
    fn observed_all(&self, session: SessionId, tool: &str) -> Vec<(bool, String)> {
        let events = self.events(session);
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .map(|operation| {
                events
                    .iter()
                    .find_map(|e| match &e.payload {
                        DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                            Some((true, inline(&c.observation)))
                        }
                        // Failed, cancelled or unknown.
                        payload => payload
                            .operation_ending()
                            .filter(|(id, _, _)| *id == operation)
                            .map(|(_, _, error)| (false, error.to_owned())),
                    })
                    .expect("it finished")
            })
            .collect()
    }

    fn all(&self, session: SessionId, event_type: &str) -> Vec<EventId> {
        self.events(session)
            .into_iter()
            .filter(|e| e.event_type.as_str() == event_type)
            .map(|e| e.id)
            .collect()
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
    assert!(
        first_line.contains("1970-01-01T"),
        "a line says when: {read}"
    );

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
    assert!(said.contains("no event"), "not found, not refused: {said}");
}

// A long session is paged. A search returns at most twenty however many it is
// asked for and says when its page held fewer, without pointing a ranked list
// at `history.read`; a read stops at its page or its limit and says where to
// continue, never past the `to` it was given, and is refused when `to` comes
// before `from`. No line is memory's or the compiler's own.
#[tokio::test]
async fn a_long_session_is_paged_within_the_limits() {
    let lab = Lab::new();
    let answers: Vec<_> = (0..30).map(|i| text(&format!("answer {i}"))).collect();
    let first = lab.runtime(&answers, tool_capabilities());
    let session = first.create_session("walk the list").await.unwrap();
    for i in 0..30 {
        say(
            &first,
            session,
            &format!("check item {i} on the release list"),
        )
        .await;
    }
    let said = lab.all(session, "session.user_message.received");

    let second = lab.runtime(
        &[
            call(
                "history.search",
                serde_json::json!({ "query": "release list", "limit": 500 }),
            ),
            call("history.read", serde_json::json!({ "from": said[0] })),
            call(
                "history.read",
                serde_json::json!({ "from": said[0], "to": said[3], "limit": 2 }),
            ),
            call(
                "history.read",
                serde_json::json!({ "from": said[3], "to": said[0] }),
            ),
            call(
                "history.read",
                serde_json::json!({ "from": said[0], "to": said[1] }),
            ),
            text("done"),
        ],
        tool_capabilities(),
    );
    say(&second, session, "page through it").await;

    let (ok, found) = lab.observed(session, "history.search");
    assert!(ok, "{found}");
    let heading = found.lines().next().unwrap();
    let held: usize = heading.split(' ').next().unwrap().parse().unwrap();
    let more: usize = heading
        .split("; ")
        .nth(1)
        .map_or(0, |rest| rest.split(' ').next().unwrap().parse().unwrap());
    assert_eq!(held + more, 20, "twenty at most: {heading}");
    assert_eq!(found.lines().count(), held + 1);
    assert!(!found.contains("history.read"), "{heading}");

    let reads = lab.observed_all(session, "history.read");
    assert_eq!(reads.len(), 4);

    // From the start with no limit: the page stops, and the next read
    // begins at the first event this one did not show.
    let (ok, whole) = &reads[0];
    assert!(ok, "{whole}");
    let heading = whole.lines().next().unwrap();
    let (count, next) = heading
        .split_once(" event(s); continue with history.read from ")
        .expect("the page says where to continue");
    let count: usize = count.parse().unwrap();
    assert!(count < 50, "the page, not the limit, stopped it: {heading}");
    let order: Vec<EventId> = lab
        .events(session)
        .iter()
        .filter(|e| {
            let name = e.event_type.as_str();
            [
                "session.",
                "turn.",
                "task.",
                "tool.",
                "operation.",
                "approval.",
            ]
            .iter()
            .any(|f| name.starts_with(f))
        })
        .map(|e| e.id)
        .collect();
    let start = order.iter().position(|id| *id == said[0]).unwrap();
    assert_eq!(next, order[start + count].to_string());
    for line in whole.lines().skip(1) {
        assert!(
            !line.contains(" memory.") && !line.contains(" context."),
            "only history's families: {line}"
        );
    }

    // Bounded by `to` and a limit: continues within the bound.
    let (ok, bounded) = &reads[1];
    assert!(ok, "{bounded}");
    assert_eq!(
        bounded.lines().next().unwrap(),
        format!(
            "2 event(s); continue with history.read from {} to {}",
            order[start + 2],
            said[3]
        )
    );

    // `to` before `from` is a mistake, said as one.
    let (ok, backwards) = &reads[2];
    assert!(!ok);
    assert!(backwards.contains("comes before"), "{backwards}");

    // A range that fits ends at its `to`, with nothing to continue.
    let (ok, fitted) = &reads[3];
    assert!(ok, "{fitted}");
    assert!(!fitted.contains("continue"), "{fitted}");
    assert!(
        fitted
            .lines()
            .last()
            .unwrap()
            .starts_with(&said[1].to_string()),
        "{fitted}"
    );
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
