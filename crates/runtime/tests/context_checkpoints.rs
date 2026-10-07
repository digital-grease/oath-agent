//! Compaction.
//!
//! Through real sessions driven by the scripted model: a checkpoint is made
//! once ten messages have left the transcript tail uncovered, is shown at P5,
//! is assembled from records with requests held by identity, and its
//! successor carries it forward.

use std::sync::Arc;

use oath_core::checkpoint::CheckpointBody;
use oath_core::context::{ContextManifest, ContextPriority, FragmentKind};
use oath_core::event::DomainEvent;
use oath_core::ids::{EventId, SessionId, TurnId};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{context, inference, session as session_repo};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Harness {
    _dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    runtime: InProcessSessionRuntime,
}

impl Harness {
    /// A runtime whose model answers `turns` times.
    fn answering(turns: usize) -> Self {
        Self::with((0..turns).map(|i| answer(&format!("answer {i}"))).collect())
    }

    /// A runtime whose model follows `script`.
    fn with(script: Vec<serde_json::Value>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "fn one() {}\n").unwrap();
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
            &workspace,
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": script }).to_string(),
            },
        )
        .granting(tool_capabilities())
        .unwrap();
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            clock,
            config,
        )
        .unwrap();
        Self {
            _dir: dir,
            db,
            writer,
            artifacts,
            runtime,
        }
    }

    async fn converse(&self, session: SessionId, turns: usize) {
        for i in 0..turns {
            self.runtime
                .prompt(
                    session,
                    &format!("request {i}: please look into item {i} of the release checklist"),
                    Cancellation::new(),
                )
                .await
                .unwrap();
        }
    }

    fn turn(&self, session: SessionId, index: usize) -> TurnId {
        session_repo::list_turns(&self.db.reader().unwrap(), session).unwrap()[index].id
    }

    fn last_manifest(&self, turn: TurnId) -> ContextManifest {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn)
            .unwrap()
            .pop()
            .unwrap()
    }

    fn body(&self, checkpoint: &oath_core::checkpoint::ContextCheckpoint) -> CheckpointBody {
        serde_json::from_slice(&self.artifacts.get(checkpoint.body_artifact_id).unwrap()).unwrap()
    }

    fn requests(&self, session: SessionId) -> Vec<EventId> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
            .into_iter()
            .filter(|e| matches!(e.payload, DomainEvent::UserMessageReceived(_)))
            .map(|e| e.id)
            .collect()
    }
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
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

fn checkpoint_in(manifest: &ContextManifest) -> Option<&oath_core::context::SelectedFragment> {
    manifest
        .selected_fragments
        .iter()
        .find(|f| f.kind == FragmentKind::Checkpoint)
}

// No checkpoint while what left the tail is fewer than ten messages; one as
// soon as it is ten, shown at P5 with the lowest standing.
#[tokio::test]
async fn a_checkpoint_is_made_once_ten_messages_leave_the_tail_and_shown_at_p5() {
    let h = Harness::answering(16);
    let session = h.runtime.create_session("ship the release").await.unwrap();
    h.converse(session, 15).await;
    assert!(
        context::latest(&h.db.reader().unwrap(), session)
            .unwrap()
            .is_none()
    );
    assert!(checkpoint_in(&h.last_manifest(h.turn(session, 14))).is_none());

    h.converse(session, 1).await;
    let reader = h.db.reader().unwrap();
    let checkpoint = context::latest(&reader, session).unwrap().expect("made");
    assert_eq!(checkpoint.sequence, 1);
    assert_eq!(checkpoint.parent_checkpoint_id, None);

    let shown = checkpoint_in(&h.last_manifest(h.turn(session, 15)))
        .cloned()
        .expect("shown in the compilation that made it");
    assert_eq!(shown.priority, Some(ContextPriority::HistoricalContext));
    assert_eq!(
        shown.context_authority,
        oath_core::context::ContextAuthority::ExternalEvidence
    );
    assert_eq!(
        shown.source_ref,
        format!("context-checkpoint:{}", checkpoint.id)
    );

    // Its body holds the first five requests, the ones that left the tail, by
    // identity, and the goal from the task's contract.
    let body = h.body(&checkpoint);
    assert_eq!(body.requests, h.requests(session)[..5].to_vec());
    assert_eq!(body.goal, "ship the release");
}

// A checkpoint holds identities, not copies of what was said; its rendering
// reads the words from the ledger.
#[tokio::test]
async fn a_checkpoint_holds_requests_by_identity_and_reads_their_words_when_rendered() {
    let h = Harness::answering(16);
    let session = h.runtime.create_session("ship the release").await.unwrap();
    h.converse(session, 16).await;
    let checkpoint = context::latest(&h.db.reader().unwrap(), session)
        .unwrap()
        .unwrap();
    let stored = String::from_utf8(h.artifacts.get(checkpoint.body_artifact_id).unwrap()).unwrap();
    assert!(!stored.contains("release checklist"), "{stored}");

    let events = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let fragment = oath_runtime::checkpoint::fragment(&checkpoint, &h.body(&checkpoint), &events);
    let full = &fragment.renderings.last().unwrap().text;
    assert!(
        full.contains("request 0: please look into item 0 of the release checklist"),
        "{full}"
    );
    assert!(full.contains("navigation, not evidence"), "{full}");
}

// The next checkpoint waits for ten more messages, names its parent, and
// carries the parent's lists forward rather than summarizing them.
#[tokio::test]
async fn the_next_checkpoint_waits_for_ten_more_and_carries_its_parent_forward() {
    let h = Harness::answering(21);
    let session = h.runtime.create_session("ship the release").await.unwrap();
    h.converse(session, 20).await;
    let first = context::latest(&h.db.reader().unwrap(), session)
        .unwrap()
        .unwrap();
    assert_eq!(first.sequence, 1, "one only, until ten more have left");

    h.converse(session, 1).await;
    let reader = h.db.reader().unwrap();
    let all = context::list(&reader, session).unwrap();
    assert_eq!(all.len(), 2);
    let second = &all[1];
    assert_eq!(second.parent_checkpoint_id, Some(first.id));
    assert!(second.covered_through.global_seq > first.covered_through.global_seq);

    let body = h.body(second);
    assert_eq!(body.requests, h.requests(session)[..10].to_vec());
    assert!(
        body.completed_work
            .iter()
            .any(|work| work.starts_with("turn ") && work.contains("COMPLETED")),
        "{:?}",
        body.completed_work
    );

    let created = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap()
        .into_iter()
        .filter(|e| e.event_type.as_str() == "context.checkpoint.created")
        .count();
    assert_eq!(created, 2);
}

// What the session's operations did is in the checkpoint, from their own
// records: the file a patch changed and the operation that failed. The patch's
// arguments are larger than an event holds inline, so they are stored as an
// artifact and its path is read back from there.
#[tokio::test]
async fn a_checkpoint_records_the_files_changed_and_the_failures_from_operations() {
    let mut script = vec![
        call(
            "patch",
            serde_json::json!({
                "path": "src/lib.rs",
                "operations": [{ "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1,
                                 "content": format!("fn two() {{}}\n{}", "// padding\n".repeat(900)) }]
            }),
        ),
        answer("patched"),
        call(
            "inspect.file",
            serde_json::json!({ "path": "src/missing.rs" }),
        ),
        answer("it is missing"),
    ];
    script.extend((0..14).map(|i| answer(&format!("answer {i}"))));
    let h = Harness::with(script);
    let session = h.runtime.create_session("ship the release").await.unwrap();
    h.converse(session, 16).await;

    let checkpoint = context::latest(&h.db.reader().unwrap(), session)
        .unwrap()
        .expect("made");
    let body = h.body(&checkpoint);
    assert_eq!(body.files_changed, vec!["src/lib.rs".to_owned()]);
    assert_eq!(body.known_failures.len(), 1);
    assert_eq!(
        body.important_identifiers.len(),
        2,
        "{:?}",
        body.important_identifiers
    );

    let events = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let fragment = oath_runtime::checkpoint::fragment(&checkpoint, &body, &events);
    let full = &fragment.renderings.last().unwrap().text;
    assert!(full.contains("files changed:\n  - src/lib.rs"), "{full}");
    assert!(
        full.contains(&format!("{}: ", body.known_failures[0])),
        "the failure is shown with its gist: {full}"
    );
}

// A checkpoint body that cannot be read does not stop compaction. The next
// compilation assembles a checkpoint afresh from the session's start, the
// ledger being canonical, and shows it.
#[tokio::test]
async fn an_unreadable_checkpoint_body_is_rebuilt_from_the_ledger() {
    let h = Harness::answering(17);
    let session = h.runtime.create_session("ship the release").await.unwrap();
    h.converse(session, 16).await;
    let first = context::latest(&h.db.reader().unwrap(), session)
        .unwrap()
        .unwrap();
    h.artifacts.purge_content(first.body_artifact_id).unwrap();

    h.converse(session, 1).await;
    let reader = h.db.reader().unwrap();
    let rebuilt = context::latest(&reader, session).unwrap().unwrap();
    assert_eq!(rebuilt.sequence, 2);
    assert_eq!(rebuilt.parent_checkpoint_id, Some(first.id));
    let body = h.body(&rebuilt);
    assert_eq!(
        body.requests[0],
        h.requests(session)[0],
        "assembled from the session's start"
    );
    let shown = h.last_manifest(h.turn(session, 16));
    assert!(checkpoint_in(&shown).is_some(), "and shown");
}

// Memories the session made, not only those it recalled, are named; and a
// checkpoint's every rendering says it is navigation.
#[tokio::test]
async fn a_checkpoint_names_the_memories_made_and_every_rendering_is_navigation() {
    let h = Harness::answering(16);
    let session = h.runtime.create_session("ship the release").await.unwrap();
    h.runtime
        .prompt(
            session,
            "remember everywhere: tabs are preferred over spaces",
            Cancellation::new(),
        )
        .await
        .unwrap();
    h.converse(session, 15).await;
    let checkpoint = context::latest(&h.db.reader().unwrap(), session)
        .unwrap()
        .unwrap();
    let body = h.body(&checkpoint);
    let made = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::default())
        .unwrap()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::MemoryCreated(created) => Some(created.memory_id),
            _ => None,
        })
        .expect("the person's memory was made");
    assert!(body.memory_refs.contains(&made), "{:?}", body.memory_refs);

    // Named because it was made, not only because a later recall showed it:
    // assembled again from the same range with every recall taken out, it is
    // still there.
    let reader = h.db.reader().unwrap();
    let task_id = session_repo::get(&reader, session)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    let task = oath_store::repository::task::get(&reader, task_id)
        .unwrap()
        .unwrap();
    let state = oath_store::repository::task::get_state(&reader, task_id)
        .unwrap()
        .unwrap();
    let without_recalls: Vec<_> = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap()
        .into_iter()
        .filter(|e| e.global_seq <= checkpoint.covered_through.global_seq)
        .filter(|e| !matches!(e.payload, DomainEvent::MemoryRecalled(_)))
        .collect();
    let reassembled = oath_runtime::checkpoint::assemble(
        None,
        &without_recalls,
        oath_runtime::checkpoint::Records {
            task: &task,
            state: &state,
            constraints: &[],
            decisions: &[],
        },
        &|_| None,
    );
    assert!(
        reassembled.memory_refs.contains(&made),
        "{:?}",
        reassembled.memory_refs
    );

    let events = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let fragment = oath_runtime::checkpoint::fragment(&checkpoint, &body, &events);
    for rendering in &fragment.renderings {
        assert!(
            rendering
                .text
                .to_lowercase()
                .contains("navigation, not evidence"),
            "{:?}: {}",
            rendering.fidelity,
            rendering.text
        );
    }
}
