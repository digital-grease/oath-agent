//! A person's acts on memory, and a session's close, over the real socket.
//!
//! Who acts is the connection's peer identity, never a field. The client sees
//! a scope question in the snapshot and answers it; a close consolidates and
//! ends the session; a daemon consolidates a session left idle.

use crate::common;

use std::time::Duration;

use common::Harness;
use oath_core::ids::SessionId;
use oath_core::memory::ScopeBinding;
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    MemoryAnswerScopeParams, MemoryConsolidateParams, MemoryForgetParams, MemoryPinParams,
    MemoryRememberParams, Request, Response, SessionAttachParams, SessionCloseParams,
    SessionCreateParams, SessionPromptParams,
};
use oath_protocol::dto::{MemoryKind, MemoryOutcome, ScopeAnswer, SessionState};
use oath_protocol::error::ProtocolErrorCode;

async fn create(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "keep the store fast".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn prompt(client: &Client, session_id: SessionId, text: &str) {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: text.into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .unwrap();
}

async fn snapshot(client: &Client, session_id: SessionId) -> oath_protocol::dto::SessionSnapshot {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionAttach(attached) => attached.snapshot,
        other => panic!("{other:?}"),
    }
}

fn refusal(result: Result<Response, ClientError>) -> ProtocolErrorCode {
    match result {
        Err(ClientError::Server(error)) => error.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remembering_over_the_socket_is_the_persons_and_can_be_pinned_and_forgotten() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let remembered = client
        .call(Request::MemoryRemember(MemoryRememberParams {
            content: "use WAL mode".into(),
            kind: MemoryKind::Decision,
            scope: ScopeAnswer::Everywhere,
            session_id: None,
            path: None,
        }))
        .await
        .unwrap();
    let Response::MemoryRemember(result) = remembered else {
        panic!("{remembered:?}")
    };
    assert_eq!(result.outcome, MemoryOutcome::Remembered);
    let memory_id = result.memory_id.unwrap();
    // "Everywhere" for a person is everywhere that person works: the scope
    // binds the connection's peer, and nothing else.
    let memory =
        oath_store::repository::memory::get(&open_store(&harness).reader().unwrap(), memory_id)
            .unwrap()
            .unwrap();
    assert!(
        matches!(memory.scope.bindings(), [ScopeBinding::User(_)]),
        "{:?}",
        memory.scope
    );

    assert!(matches!(
        client
            .call(Request::MemoryPin(MemoryPinParams { memory_id }))
            .await
            .unwrap(),
        Response::MemoryPin
    ));
    assert!(matches!(
        client
            .call(Request::MemoryForget(MemoryForgetParams {
                memory_id: Some(memory_id),
                proposal_id: None,
            }))
            .await
            .unwrap(),
        Response::MemoryForget
    ));
    // Forgotten once; a second forget finds nothing to forget.
    assert_eq!(
        refusal(
            client
                .call(Request::MemoryForget(MemoryForgetParams {
                    memory_id: Some(memory_id),
                    proposal_id: None,
                }))
                .await
        ),
        ProtocolErrorCode::NotFound
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_project_memory_outside_any_project_is_refused() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let code = refusal(
        client
            .call(Request::MemoryRemember(MemoryRememberParams {
                content: "tabs, not spaces".into(),
                kind: MemoryKind::Preference,
                scope: ScopeAnswer::Project,
                session_id: None,
                path: None,
            }))
            .await,
    );
    assert_eq!(code, ProtocolErrorCode::Conflict);
    harness.stop().await;
}

// The question is in the snapshot, and the client answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_question_reaches_the_snapshot_and_is_answered_over_the_socket() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client).await;
    prompt(
        &client,
        session_id,
        "remember: run clippy before every commit",
    )
    .await;

    let pending = snapshot(&client, session_id).await.pending_memory_questions;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].content, "run clippy before every commit");

    let answered = client
        .call(Request::MemoryAnswerScope(MemoryAnswerScopeParams {
            question_id: pending[0].question_id,
            answer: ScopeAnswer::Project,
        }))
        .await
        .unwrap();
    let Response::MemoryAnswerScope(result) = answered else {
        panic!("{answered:?}")
    };
    assert_eq!(result.outcome, MemoryOutcome::Remembered);
    assert!(
        snapshot(&client, session_id)
            .await
            .pending_memory_questions
            .is_empty()
    );
    harness.stop().await;
}

// Found: a close is refused while the session is doing anything, rather than
// queued behind the work or run beside it. A held worker lease is what a turn
// in flight holds: one held before any turn of the session has ended is refused
// at once. One held after its turn has ended is what the turn's own ending
// holds (its curator, its checkpoint), which the close waits for, at most the
// daemon's `AFTER_TURN_WAIT`, and then closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_a_busy_session_is_refused_and_waits_only_for_an_ended_turns_work() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client).await;

    let busy = harness.daemon.registry().worker_for(session_id);
    let asked = std::time::Instant::now();
    let code = refusal(
        client
            .call(Request::SessionClose(SessionCloseParams { session_id }))
            .await,
    );
    assert_eq!(code, ProtocolErrorCode::Conflict);
    assert!(
        asked.elapsed() < std::time::Duration::from_secs(5),
        "refused at once: {:?}",
        asked.elapsed()
    );
    assert_eq!(
        snapshot(&client, session_id).await.session.status,
        SessionState::Active
    );
    drop(busy);
    harness.daemon.registry().release(session_id);

    prompt(&client, session_id, "look at the store").await;
    let _ending = harness.daemon.registry().worker_for(session_id);
    let closing = tokio::spawn(async move {
        let closed = client
            .call(Request::SessionClose(SessionCloseParams { session_id }))
            .await;
        (client, closed)
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        !closing.is_finished(),
        "the close waits for the ended turn's work"
    );
    harness.daemon.registry().release(session_id);
    let (client, closed) = closing.await.unwrap();
    let closed = closed.unwrap();
    assert!(matches!(closed, Response::SessionClose(_)), "{closed:?}");
    assert_eq!(
        snapshot(&client, session_id).await.session.status,
        SessionState::Completed
    );
    harness.stop().await;
}

// A close consolidates, ends the session, and takes no more turns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_over_the_socket_consolidates_and_ends_the_session() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client).await;
    prompt(&client, session_id, "look at the store").await;

    let closed = client
        .call(Request::SessionClose(SessionCloseParams { session_id }))
        .await
        .unwrap();
    let Response::SessionClose(result) = closed else {
        panic!("{closed:?}")
    };
    assert!(result.episode_id.is_some());
    assert_eq!(
        snapshot(&client, session_id).await.session.status,
        SessionState::Completed
    );

    let again = client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "more".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await;
    assert!(again.is_err(), "a closed session takes no turn");
    // Consolidating it again finds nothing new.
    let consolidated = client
        .call(Request::MemoryConsolidate(MemoryConsolidateParams {
            session_id,
        }))
        .await
        .unwrap();
    assert!(matches!(
        consolidated,
        Response::MemoryConsolidate(result) if !result.consolidated
    ));
    harness.stop().await;
}

// A daemon consolidates a session left idle, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_consolidates_a_session_left_idle_once() {
    let harness = Harness::start_with_idle(Duration::from_millis(50)).await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client).await;
    prompt(&client, session_id, "do some work").await;

    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let episodes = loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let completed = consolidations(&harness, session_id);
        if completed > 0 || std::time::Instant::now() > deadline {
            break completed;
        }
    };
    assert_eq!(episodes, 1, "the idle session was consolidated");
    // Given time to look again, it is not consolidated a second time.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(consolidations(&harness, session_id), 1);
    harness.stop().await;
}

fn open_store(harness: &Harness) -> std::sync::Arc<oath_store::Database> {
    std::sync::Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&harness.data_dir()),
        ))
        .unwrap(),
    )
}

fn consolidations(harness: &Harness, session_id: SessionId) -> usize {
    use oath_store::{EventQuery, EventStore as _};
    oath_store::SqliteEventStore::new(open_store(harness), std::sync::Arc::default())
        .read(&EventQuery::for_session(session_id))
        .unwrap()
        .iter()
        .filter(|e| e.event_type.as_str() == "memory.consolidation.completed")
        .count()
}

// A context is explained over the socket, the manifest the session's prompt
// compiled, with its budget and every fragment's class.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_context_is_explained_over_the_socket() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client).await;
    prompt(&client, session_id, "look at the store").await;

    let inspected = client
        .call(Request::ContextInspect(
            oath_protocol::command::ContextInspectParams {
                session_id,
                turn_id: None,
                manifest_id: None,
            },
        ))
        .await
        .unwrap();
    let Response::ContextInspect(result) = inspected else {
        panic!("{inspected:?}")
    };
    assert!(result.turn_id.is_some());
    assert!(result.budget.optional_budget.is_some());
    assert_eq!(
        result.budget.spent,
        result.selected.iter().map(|f| f.token_cost).sum::<u64>()
    );
    assert!(result.selected.iter().all(|f| f.class.is_some()));
    assert!(
        result
            .selected
            .iter()
            .any(|f| f.kind == oath_protocol::dto::ContextFragmentKind::Policy)
    );

    // Another session's manifest is not found.
    let other = create(&client).await;
    let code = refusal(
        client
            .call(Request::ContextInspect(
                oath_protocol::command::ContextInspectParams {
                    session_id: other,
                    turn_id: None,
                    manifest_id: Some(result.manifest_id),
                },
            ))
            .await,
    );
    assert_eq!(code, ProtocolErrorCode::NotFound);
    harness.stop().await;
}

// A person lists their memories over the socket and shows one in full, with the
// curation that made it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_lists_and_shows_their_memory_over_the_socket() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let remembered = client
        .call(Request::MemoryRemember(MemoryRememberParams {
            content: "use WAL mode".into(),
            kind: MemoryKind::Decision,
            scope: ScopeAnswer::Everywhere,
            session_id: None,
            path: None,
        }))
        .await
        .unwrap();
    let Response::MemoryRemember(act) = remembered else {
        panic!("{remembered:?}")
    };
    let memory_id = act.memory_id.unwrap();

    let listed = client
        .call(Request::MemoryInspect(
            oath_protocol::command::MemoryInspectParams::default(),
        ))
        .await
        .unwrap();
    let Response::MemoryInspect(listing) = listed else {
        panic!("{listed:?}")
    };
    assert_eq!(listing.memories.len(), 1);
    assert_eq!(listing.memories[0].memory_id, memory_id);
    assert_eq!(listing.memories[0].content.as_deref(), Some("use WAL mode"));
    assert!(listing.detail.is_none());

    let shown = client
        .call(Request::MemoryInspect(
            oath_protocol::command::MemoryInspectParams {
                memory_id: Some(memory_id),
                ..Default::default()
            },
        ))
        .await
        .unwrap();
    let Response::MemoryInspect(shown) = shown else {
        panic!("{shown:?}")
    };
    let detail = shown.detail.expect("shown in full");
    assert_eq!(detail.memory.memory_id, memory_id);
    assert!(
        detail
            .curations
            .iter()
            .any(|c| c.action == oath_protocol::dto::CurationDecision::Promote)
    );
    assert!(!detail.evidence.is_empty());
    harness.stop().await;
}

// A working-memory note is never shown to a client. The artifact holding its
// words is refused by `artifact.get` as if there were none, though the call
// that stored it is in the session, and the client is attached to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_cannot_read_a_working_memory_notes_words() {
    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "memory.note",
                      "arguments": serde_json::json!({ "kind": "PRIVATE_NOTE",
                                                       "content": "zebra quartz hunch" }).to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "noted" }] }
    ] })
    .to_string();
    let harness = Harness::start_with(&script).await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client).await;
    prompt(&client, session_id, "think").await;

    let words = {
        use oath_store::{EventQuery, EventStore as _};
        oath_store::SqliteEventStore::new(open_store(&harness), std::sync::Arc::default())
            .read(&EventQuery::for_session(session_id))
            .unwrap()
            .into_iter()
            .find_map(|e| match e.payload {
                oath_core::event::DomainEvent::WorkingMemoryItemCreated(created) => {
                    Some(created.content_artifact_id)
                }
                _ => None,
            })
            .expect("the note was kept")
    };
    // Even to a connection attached to the session whose event names it: what
    // is refused is the note, not another session's.
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap();
    let asked = client
        .call(Request::ArtifactGet(
            oath_protocol::command::ArtifactGetParams {
                artifact_id: words,
                line_range: Some((1, 5)),
                byte_range: None,
            },
        ))
        .await;
    assert!(
        !format!("{asked:?}").contains("zebra"),
        "nothing of it reaches the client"
    );
    assert_eq!(refusal(asked), ProtocolErrorCode::NotFound);
    // Its bytes are refused alike: a byte range is the same method, reaching
    // what a line range reaches and nothing more.
    let sliced = client
        .call(Request::ArtifactGet(
            oath_protocol::command::ArtifactGetParams {
                artifact_id: words,
                line_range: None,
                byte_range: Some(oath_protocol::command::ByteRange {
                    offset: 0,
                    length: 64,
                }),
            },
        ))
        .await;
    assert_eq!(refusal(sliced), ProtocolErrorCode::NotFound);
    harness.stop().await;
}
