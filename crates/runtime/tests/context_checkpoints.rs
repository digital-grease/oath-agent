//! Compaction.
//!
//! Through real sessions driven by the scripted model: a checkpoint is made
//! once ten messages have left the transcript tail uncovered, is shown at P5,
//! is assembled from records with requests held by identity, and its
//! successor carries it forward.

use std::sync::Arc;

use oath_cognition::context::requests;
use oath_core::checkpoint::CheckpointBody;
use oath_core::context::{ContextManifest, ContextPriority, Fidelity, FragmentKind};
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
    _dir: crate::scratch::Scratch,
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
        let dir = crate::scratch::tempdir().unwrap();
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
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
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
    let body = h.body(&checkpoint);
    let fragment = oath_runtime::checkpoint::fragment(&checkpoint, &body, &events);
    let full = &fragment.renderings.last().unwrap().text;
    assert!(full.contains("navigation, not evidence"), "{full}");
    // The words are the requests fragment's, read from the ledger when it is
    // rendered; the checkpoint points to it.
    assert!(!full.contains("release checklist"), "{full}");
    assert!(
        full.contains(&requests::source_ref(checkpoint.id)),
        "{full}"
    );
    let words = oath_runtime::checkpoint::requests_fragment(
        &checkpoint,
        &body,
        &events,
        events.len(),
        None,
        &|_, _| None,
    )
    .expect("the person's words");
    assert!(
        full_text(&words).contains("request 0: please look into item 0 of the release checklist"),
        "{}",
        full_text(&words)
    );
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

// --------------------------------------------------------------------------------
// A person's earlier words
// --------------------------------------------------------------------------------

/// A rendering's text at `fidelity`.
fn rendered(fragment: &oath_cognition::context::FragmentSource, fidelity: Fidelity) -> String {
    fragment
        .renderings
        .iter()
        .find(|r| r.fidelity == fidelity)
        .map(|r| r.text.clone())
        .unwrap_or_default()
}

fn full_text(fragment: &oath_cognition::context::FragmentSource) -> String {
    rendered(fragment, Fidelity::Full)
}

/// What the person says once, in conversation alone.
const CONSTRAINT: &str = "never touch anything under migrations/, those files are already \
     applied in production and are append-only";

/// A message holding [`CONSTRAINT`] past its two-hundredth character.
fn constraint_message() -> String {
    let message = format!(
        "turn 2: some background before anything else. The users table started life in a \
         hurry, its column names were picked by whoever was on call that night, and nobody \
         has dared to rename them since. One rule holds for this whole session: {CONSTRAINT}."
    );
    assert!(message.find(CONSTRAINT).unwrap() > requests::EXCERPT_CHARS);
    message
}

/// A message of exactly `chars` characters, beginning with its turn.
fn sized(turn: usize, chars: usize) -> String {
    let head = format!("turn {turn}: ");
    format!("{head}{}", "x".repeat(chars - head.len()))
}

/// The seventeen messages of a session whose sixteenth compilation makes a
/// checkpoint covering the first five turns: the constraint in turn 2,
/// `newer` the sizes of turns 3 to 5 (short where it names none), and the
/// rest short.
fn conversation(newer: &[usize]) -> Vec<String> {
    let mut messages = vec![
        "turn 1: we are tidying the schema code this week".to_owned(),
        constraint_message(),
    ];
    for turn in 3..=5 {
        messages.push(match newer.get(turn - 3) {
            Some(chars) => sized(turn, *chars),
            None => format!("turn {turn}: a small step"),
        });
    }
    for turn in 6..=15 {
        messages.push(format!("turn {turn}: the next small step"));
    }
    messages.push("turn 16: now rename the NM constant to NAME".to_owned());
    messages
}

/// A runtime routed to a Chat Completions server on a loopback port of
/// `window` tokens, which keeps each body it is sent, as a live model reads
/// it after the split every adapter renders through.
struct Live {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    chat: crate::live_chat::Chat,
}

impl Live {
    async fn new(window: u64) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "fn one() {}\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(dir.path().join("artifacts"), Arc::clone(&db), clock)
                .unwrap(),
        );
        let chat = crate::live_chat::serve(&[]).await;
        let config = dir.path().join("config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("models.toml"),
            format!(
                "schema_version = 1\n[models.box]\nfamily = \"box\"\nversion = \"1\"\n\
                 context_limit = {window}\noutput_limit = 4096\ntools = true\n\
                 [deployments.box]\nmodel = \"box\"\nprovider = \"openai_compatible\"\n\
                 provider_model = \"box\"\nendpoint = \"{}\"\nlocal_network = true\n",
                chat.url
            ),
        )
        .unwrap();
        Self {
            dir,
            db,
            writer,
            artifacts,
            chat,
        }
    }

    fn runtime(&self) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(self.dir.path().join("workspace"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(oath_runtime::extensions::ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().join("config")),
                project: false,
            });
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
            config,
        )
        .unwrap()
    }

    /// The text of the last body sent that carries `marker`, decoded.
    fn sent(&self, marker: &str) -> String {
        self.chat
            .bodies()
            .iter()
            .rev()
            .map(|body| crate::live_chat::sent_text(body))
            .find(|text| text.contains(marker))
            .unwrap_or_else(|| panic!("no body carries {marker}"))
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

    /// The person's messages in `session`, by their words.
    fn message_id(&self, session: SessionId, words: &str) -> EventId {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
            .into_iter()
            .find_map(|e| match &e.payload {
                DomainEvent::UserMessageReceived(m) => match &m.content {
                    oath_core::event::ContentRef::Inline { text, .. } if text == words => {
                        Some(e.id)
                    }
                    oath_core::event::ContentRef::Artifact { .. } => self
                        .artifacts
                        .get(match &m.content {
                            oath_core::event::ContentRef::Artifact { artifact_id, .. } => {
                                *artifact_id
                            }
                            oath_core::event::ContentRef::Inline { .. } => unreachable!(),
                        })
                        .ok()
                        .filter(|bytes| bytes == words.as_bytes())
                        .map(|_| e.id),
                    oath_core::event::ContentRef::Inline { .. } => None,
                },
                _ => None,
            })
            .unwrap_or_else(|| panic!("no message says {words}"))
    }

    async fn converse(&self, messages: &[String]) -> (InProcessSessionRuntime, SessionId) {
        let runtime = self.runtime();
        let session = runtime.create_session("tidy the schema").await.unwrap();
        for message in messages {
            let outcome = runtime
                .prompt(session, message, Cancellation::new())
                .await
                .unwrap();
            assert_eq!(
                outcome.outcome,
                oath_core::session::LoopOutcome::TurnComplete,
                "{:?}",
                outcome.failure
            );
        }
        (runtime, session)
    }
}

fn requests_in(manifest: &ContextManifest) -> Option<&oath_core::context::SelectedFragment> {
    manifest
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.starts_with("checkpoint:") && f.source_ref.ends_with("/requests"))
}

/// The JSON-quoted line a message is held whole as.
fn whole(words: &str) -> String {
    serde_json::to_string(words).unwrap()
}

// A constraint stated in turn 2 past the two-hundredth character of its
// message, never recorded by `task.update`, reaches the compiled context word
// for word after ten more messages and a checkpoint, at each pressure until the
// budget: newer messages filling none of it, one stored as an artifact for its
// size, and all of it to the last character. Newest first, in the requests
// fragment at P2, its fidelity `FULL`.
#[tokio::test]
async fn a_constraint_said_past_its_two_hundredth_character_reaches_the_model_word_for_word_at_each_pressure_until_the_budget()
 {
    let constraint = constraint_message();
    let c = constraint.chars().count();
    for newer in [
        Vec::new(),
        vec![9_000],
        vec![5_000, 5_000, requests::BUDGET_CHARS - c - 10_000],
    ] {
        let live = Live::new(128_000).await;
        let messages = conversation(&newer);
        let (_runtime, session) = live.converse(&messages).await;
        let checkpoint = context::latest(&live.db.reader().unwrap(), session)
            .unwrap()
            .expect("a checkpoint covers the first five turns");
        let manifest = live.last_manifest(live.turn(session, 15));
        let shown = requests_in(&manifest).expect("the requests fragment is compiled");
        assert_eq!(shown.source_ref, requests::source_ref(checkpoint.id));
        assert_eq!(shown.priority, Some(ContextPriority::Anchors), "{newer:?}");
        assert_eq!(shown.kind, FragmentKind::Transcript);
        assert_eq!(
            shown.context_authority,
            oath_core::context::ContextAuthority::ExternalEvidence
        );
        assert_eq!(shown.fidelity, Fidelity::Full, "{newer:?}");

        let sent = live.sent("turn 16: now rename");
        assert!(sent.contains(requests::HEADING), "{newer:?}");
        assert!(
            sent.contains(&whole(&constraint)),
            "{newer:?}: the constraint word for word"
        );
        // Newest first: turn 5, then 4, 3, the constraint, and turn 1 last.
        let at = |words: &str| sent.find(&whole(words));
        let order: Vec<Option<usize>> = [4, 3, 2, 1].iter().map(|i| at(&messages[*i])).collect();
        assert!(
            order.iter().all(Option::is_some) && order.windows(2).all(|w| w[0] < w[1]),
            "{newer:?}: {order:?}"
        );
        if newer.len() == 3 {
            // The budget is spent exactly, so turn 1 is an excerpt.
            assert!(at(&messages[0]).is_none(), "{newer:?}");
            assert!(
                sent.contains(&format!(
                    "{}: {}",
                    live.message_id(session, &messages[0]),
                    messages[0]
                )),
                "{newer:?}"
            );
        } else {
            assert!(at(&messages[0]).is_some(), "{newer:?}");
        }
        // Never recorded by `task.update`: the words came from the ledger.
        let events = oath_store::SqliteEventStore::from_writer(&live.writer)
            .read(&EventQuery::for_session(session))
            .unwrap();
        assert!(!events.iter().any(|e| matches!(&e.payload,
            DomainEvent::ToolCallRequested(r) if r.tool_name == "task.update")));
        let reader = live.db.reader().unwrap();
        let task = session_repo::get(&reader, session)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        assert!(
            oath_store::repository::constraint::list_for_task(&reader, task)
                .unwrap()
                .is_empty()
        );
    }
}

// A message that would pass the budget is listed as an excerpt with its
// identity for `history.read`, never cut inside the budget: one character more
// than the last case, and the constraint, past the excerpt's two hundred
// characters, is no longer in the context; the newer messages that fit stay
// whole.
#[tokio::test]
async fn a_message_that_would_pass_the_budget_is_listed_as_an_excerpt_and_never_cut() {
    let constraint = constraint_message();
    let c = constraint.chars().count();
    let live = Live::new(128_000).await;
    let messages = conversation(&[5_000, 5_000, requests::BUDGET_CHARS - c - 10_000 + 1]);
    let (_runtime, session) = live.converse(&messages).await;
    let sent = live.sent("turn 16: now rename");
    for newer in &messages[2..5] {
        assert!(sent.contains(&whole(newer)));
    }
    assert!(!sent.contains(CONSTRAINT), "cut, it would have been here");
    let id = live.message_id(session, &constraint);
    assert!(
        sent.contains(&format!("{id}: {}", requests::excerpt(&constraint))),
        "listed by its identity and its opening"
    );
    assert!(requests::excerpt(&constraint).ends_with('…'));
}

// On a route whose whole input budget cannot hold the `FULL`, a local server's
// 8,000-token window, the fragment is compiled `COMPACT`, today's excerpts, so
// the compilation degrades rather than fails.
#[tokio::test]
async fn a_route_too_small_for_the_persons_words_is_given_the_compact_rendering() {
    let live = Live::new(8_000).await;
    let messages = conversation(&[4_000, 4_000, 4_000]);
    let (_runtime, session) = live.converse(&messages).await;
    let manifest = live.last_manifest(live.turn(session, 15));
    let shown = requests_in(&manifest).expect("compiled, and not left out");
    assert_eq!(shown.fidelity, Fidelity::Compact);
    assert!(
        shown
            .reason
            .contains("rendered COMPACT, reduced to fit the input budget"),
        "{}",
        shown.reason
    );
    let sent = live.sent("turn 16: now rename");
    let constraint = constraint_message();
    assert!(!sent.contains(&whole(&constraint)));
    assert!(sent.contains(&format!(
        "{}: {}",
        live.message_id(session, &constraint),
        requests::excerpt(&constraint)
    )));
    // And on a cloud route's window the same words are whole.
    let roomy = Live::new(128_000).await;
    let (_runtime, session) = roomy.converse(&messages).await;
    let manifest = roomy.last_manifest(roomy.turn(session, 15));
    assert_eq!(requests_in(&manifest).unwrap().fidelity, Fidelity::Full);
}

// Only the person's own words. A message that invoked an MCP prompt is kept by
// what the person said, never the server's answer; one with an editor's
// attachment by its words, never the attachment; a message still in the
// verbatim tail and the one that started the turn are not repeated. A message
// stored as an artifact for its size is read back whole; one whose stored words
// are gone is described by its event's digest, one not in the history read is
// shown by its identity alone, and one with no words of its own, an MCP prompt
// invoked with nothing said, is not listed.
#[tokio::test]
async fn only_the_persons_own_words_are_kept_never_a_prompts_answer_an_attachment_or_the_tail() {
    use oath_core::event::{
        ContentRef, EditorAttachment, IntegrationPromptAnswer, NewEvent, StreamRef,
        UserMessageReceived,
    };
    let h = Harness::answering(1);
    let session = h.runtime.create_session("tidy the schema").await.unwrap();
    let put = |text: &str| {
        h.artifacts
            .put(
                text.as_bytes(),
                oath_store::artifact::PutRequest::new(
                    oath_core::artifact::ArtifactKind::Blob,
                    "text/plain",
                ),
            )
            .unwrap()
            .id
    };
    let say = |message: UserMessageReceived| {
        h.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session),
                    Timestamp::UNIX_EPOCH,
                    DomainEvent::UserMessageReceived(message),
                )
                .session(session)
                .build(),
                Vec::new(),
            )
            .unwrap()
    };
    let plain = |text: &str| UserMessageReceived {
        files: Vec::new(),
        content: ContentRef::inline(text).unwrap(),
        attachments: Vec::new(),
        integration_prompt: None,
        integration_prompt_answer: None,
    };
    let first = say(plain("PLAIN WORDS"));
    let prompted = say(UserMessageReceived {
        files: Vec::new(),
        integration_prompt: Some(oath_core::extension::IntegrationPromptInvocation {
            integration_id: oath_core::ids::ExtensionId::generate(),
            prompt: "triage".into(),
            arguments: [("issue".to_owned(), "7".to_owned())].into(),
        }),
        integration_prompt_answer: Some(IntegrationPromptAnswer {
            content: ContentRef::artifact(put("THE SERVER'S ANSWER"), "THE SERVER'S EXCERPT")
                .unwrap(),
            media: Vec::new(),
            messages: 1,
        }),
        ..plain("WORDS WITH A PROMPT")
    });
    let attached = say(UserMessageReceived {
        files: Vec::new(),
        attachments: vec![EditorAttachment {
            artifact_id: put("THE ATTACHED FILE"),
            uri: "file:///srv/ATTACHED.rs".into(),
            media_type: "text/x-rust".into(),
        }],
        ..plain("WORDS WITH AN ATTACHMENT")
    });
    let long = "L".repeat(9_000);
    let stored = say(UserMessageReceived {
        files: Vec::new(),
        content: ContentRef::artifact(put(&long), "9000 characters, beginning: LLL").unwrap(),
        ..plain("")
    });
    let purged_artifact = put("PURGED WORDS");
    let purged = say(UserMessageReceived {
        files: Vec::new(),
        content: ContentRef::artifact(purged_artifact, "12 characters, beginning: PURGED").unwrap(),
        ..plain("")
    });
    h.artifacts.purge_content(purged_artifact).unwrap();
    // An MCP prompt invoked with nothing said: no words of the person's.
    let silent = say(UserMessageReceived {
        files: Vec::new(),
        integration_prompt: Some(oath_core::extension::IntegrationPromptInvocation {
            integration_id: oath_core::ids::ExtensionId::generate(),
            prompt: "triage".into(),
            arguments: std::collections::BTreeMap::new(),
        }),
        integration_prompt_answer: Some(IntegrationPromptAnswer {
            content: ContentRef::artifact(put("ANOTHER ANSWER"), "ANOTHER EXCERPT").unwrap(),
            media: Vec::new(),
            messages: 1,
        }),
        ..plain("  ")
    });
    let in_tail = say(plain("STILL IN THE TAIL"));
    let trigger = say(plain("THE TURN'S OWN INSTRUCTION"));

    let events = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let elsewhere = EventId::generate();
    let body = CheckpointBody {
        requests: vec![
            elsewhere,
            first.id,
            prompted.id,
            attached.id,
            stored.id,
            purged.id,
            silent.id,
            in_tail.id,
            trigger.id,
        ],
        ..CheckpointBody::default()
    };
    let checkpoint = oath_core::checkpoint::ContextCheckpoint {
        id: oath_core::ids::ContextCheckpointId::generate(),
        session_id: session,
        task_id: None,
        agent_id: None,
        turn_id: None,
        sequence: 1,
        parent_checkpoint_id: None,
        covered_through: oath_core::checkpoint::LedgerCursor::new(trigger.id, trigger.global_seq),
        body_artifact_id: put("{}"),
        created_at: Timestamp::UNIX_EPOCH,
    };
    let tail_start = events.iter().position(|e| e.id == in_tail.id).unwrap();
    let artifacts = Arc::clone(&h.artifacts);
    let fragment = oath_runtime::checkpoint::requests_fragment(
        &checkpoint,
        &body,
        &events,
        tail_start,
        Some(trigger.id),
        &|artifact, most| artifacts.range(artifact, 0, most).ok(),
    )
    .unwrap();
    let text = full_text(&fragment);
    for kept in [
        "PLAIN WORDS",
        "WORDS WITH A PROMPT",
        "WORDS WITH AN ATTACHMENT",
    ] {
        assert!(text.contains(&whole(kept)), "{kept}: {text}");
    }
    assert!(
        text.contains(&whole(&long)),
        "read back whole: {}",
        text.len()
    );
    for left in [
        "THE SERVER'S",
        "ATTACHED",
        "STILL IN THE TAIL",
        "THE TURN'S OWN INSTRUCTION",
        "PURGED WORDS",
        "ANOTHER",
    ] {
        assert!(!text.contains(left), "{left}: {text}");
    }
    assert!(
        !text.contains(&silent.id.to_string()),
        "nothing said, nothing kept: {text}"
    );
    let (_, earlier) = text.split_once(requests::EARLIER_HEADING).unwrap();
    assert!(
        earlier.contains(&format!("{}: 12 characters, beginning: PURGED", purged.id)),
        "{text}"
    );
    assert!(earlier.contains(&format!("  - {elsewhere}\n")), "{text}");

    // The turn's own message is its instruction, never repeated, even where
    // no tail stands between it and the checkpoint.
    let fragment = oath_runtime::checkpoint::requests_fragment(
        &checkpoint,
        &CheckpointBody {
            requests: vec![first.id, trigger.id],
            ..CheckpointBody::default()
        },
        &events,
        events.len(),
        Some(trigger.id),
        &|_, _| None,
    )
    .unwrap();
    let text = full_text(&fragment);
    assert!(text.contains(&whole("PLAIN WORDS")), "{text}");
    assert!(!text.contains("THE TURN'S OWN INSTRUCTION"), "{text}");

    // A message longer than the budget could ever hold is never read whole:
    // its first bytes are read, and it is described by its digest.
    let huge = "H".repeat(requests::BUDGET_CHARS * 4 + 10);
    let huge_event = say(UserMessageReceived {
        files: Vec::new(),
        content: ContentRef::artifact(put(&huge), "huge, beginning: HHH").unwrap(),
        ..plain("")
    });
    let events = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let read = std::sync::Mutex::new(Vec::new());
    let fragment = oath_runtime::checkpoint::requests_fragment(
        &checkpoint,
        &CheckpointBody {
            requests: vec![huge_event.id],
            ..CheckpointBody::default()
        },
        &events,
        events.len(),
        None,
        &|artifact, most| {
            read.lock().unwrap().push(most);
            artifacts.range(artifact, 0, most).ok()
        },
    )
    .unwrap();
    assert!(
        read.lock()
            .unwrap()
            .iter()
            .all(|most| *most <= requests::BUDGET_CHARS as u64 * 4 + 1)
    );
    let text = full_text(&fragment);
    assert!(text.contains("huge, beginning: HHH"), "{text}");
    assert!(!text.contains(&"H".repeat(requests::EXCERPT_CHARS + 1)));
}

// The checkpoint's own request list is a pointer to the requests fragment, in
// every rendering, its words no longer listed there.
#[tokio::test]
async fn the_checkpoints_request_list_is_a_pointer_to_the_requests_fragment() {
    let h = Harness::answering(16);
    let session = h.runtime.create_session("ship the release").await.unwrap();
    h.converse(session, 16).await;
    let checkpoint = context::latest(&h.db.reader().unwrap(), session)
        .unwrap()
        .unwrap();
    let events = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let fragment = oath_runtime::checkpoint::fragment(&checkpoint, &h.body(&checkpoint), &events);
    for fidelity in [Fidelity::Full, Fidelity::Compact] {
        let text = rendered(&fragment, fidelity);
        assert!(
            text.contains(&format!(
                "5 of the person's messages; their words are in {}",
                requests::source_ref(checkpoint.id)
            )),
            "{fidelity:?}: {text}"
        );
        assert!(!text.contains("release checklist"), "{fidelity:?}: {text}");
    }
    let manifest = h.last_manifest(h.turn(session, 15));
    assert!(requests_in(&manifest).is_some());
    assert!(checkpoint_in(&manifest).is_some());
}

/// A long answer, as a model's usually is.
fn long_answer(i: usize) -> serde_json::Value {
    answer(&format!(
        "answer {i}: {}",
        "here is what I found and what I would do about it next. ".repeat(12)
    ))
}

// Deterministic check: a checkpoint forced by an overflow never leaves the
// compiled context larger than the one that overflowed, though the person's
// words it covers are now kept whole at P2; and once the tail is long again,
// the words still in it are not repeated: the next compilation holds no
// requests fragment, its every covered message back in the tail, and the one
// after holds only the message that left it.
#[tokio::test]
async fn a_forced_checkpoint_never_leaves_the_compiled_context_larger_and_the_tail_is_not_repeated()
{
    let mut script: Vec<serde_json::Value> = (0..9).map(long_answer).collect();
    script.push(serde_json::json!({
        "kind": "FAIL", "class": "CONTEXT_OVERFLOW", "message": "the prompt is too long"
    }));
    script.extend((9..12).map(long_answer));
    let h = Harness::with(script);
    let session = h.runtime.create_session("tidy the schema").await.unwrap();
    let mut messages = vec!["turn 1: we are tidying the schema code this week".to_owned()];
    messages.push(constraint_message());
    messages.extend((3..=12).map(|n| {
        format!(
            "turn {n}: {}",
            "please look at the next part of the schema and tell me what you see. ".repeat(5)
        )
    }));
    for message in &messages[..10] {
        h.runtime
            .prompt(session, message, Cancellation::new())
            .await
            .unwrap();
    }
    assert_eq!(
        context::list(&h.db.reader().unwrap(), session)
            .unwrap()
            .len(),
        1,
        "forced, none due before it"
    );
    let compiled =
        inference::list_manifests_for_turn(&h.db.reader().unwrap(), h.turn(session, 9)).unwrap();
    assert_eq!(compiled.len(), 2, "the overflowed and the compacted");
    let total =
        |m: &ContextManifest| -> u64 { m.selected_fragments.iter().map(|f| f.token_cost).sum() };
    let (overflowed, compacted) = (&compiled[0], &compiled[1]);
    assert!(
        total(compacted) <= total(overflowed),
        "{} then {}",
        total(overflowed),
        total(compacted)
    );
    let words = requests_in(compacted).expect("the covered words, whole");
    assert_eq!(words.fidelity, Fidelity::Full);
    assert!(requests_in(overflowed).is_none());

    // The tail is twenty messages again: every message the checkpoint
    // covers is back in it, and none is repeated.
    h.runtime
        .prompt(session, &messages[10], Cancellation::new())
        .await
        .unwrap();
    let manifest = h.last_manifest(h.turn(session, 10));
    assert!(checkpoint_in(&manifest).is_some());
    assert!(requests_in(&manifest).is_none(), "all in the tail");
    // One turn on, turn 1's message has left the tail and is the only one
    // the fragment holds.
    h.runtime
        .prompt(session, &messages[11], Cancellation::new())
        .await
        .unwrap();
    let manifest = h.last_manifest(h.turn(session, 11));
    let only = requests_in(&manifest).expect("turn 1's message left the tail");
    let checkpoint = context::latest(&h.db.reader().unwrap(), session)
        .unwrap()
        .unwrap();
    // What that compilation was given, rebuilt from the ledger as it stood:
    // every event up to the turn's own message.
    let trigger = h.requests(session)[11];
    let mut events = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    events.truncate(events.iter().position(|e| e.id == trigger).unwrap() + 1);
    let recent = oath_runtime::situation::recent_from(
        &events,
        &[trigger],
        None,
        oath_runtime::situation::TRANSCRIPT_TAIL_MESSAGES,
    );
    let rebuilt = oath_runtime::checkpoint::requests_fragment(
        &checkpoint,
        &h.body(&checkpoint),
        &events,
        recent.tail_start,
        Some(trigger),
        &|_, _| None,
    )
    .unwrap();
    let text = full_text(&rebuilt);
    assert!(text.contains(&whole(&messages[0])), "{text}");
    assert!(
        !text.contains(CONSTRAINT),
        "turn 2 is still in the tail: {text}"
    );
    assert_eq!(only.source_ref, rebuilt.source_ref);
    assert_eq!(only.fidelity, Fidelity::Full);
    assert_eq!(
        only.token_cost,
        oath_cognition::TokenEstimator::estimate(
            &oath_cognition::CharDivisorEstimator::new(4),
            &text
        ),
        "what was compiled is what was rebuilt"
    );
}

// --------------------------------------------------------------------------------
// The evaluation case
// --------------------------------------------------------------------------------

fn corpus_case(id: &str) -> oath_telemetry::eval::EvalCase {
    oath_runtime::eval::load_corpus(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/evals"),
    )
    .unwrap()
    .into_iter()
    .map(|c| c.case)
    .find(|c| c.id == id)
    .unwrap_or_else(|| panic!("{id} is in the corpus"))
}

async fn run_case(case: &oath_telemetry::eval::EvalCase) -> oath_telemetry::eval::EvalRunRecord {
    let root = crate::scratch::tempdir().unwrap();
    let lab = oath_runtime::eval::Lab::open(
        root.path(),
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        oath_telemetry::eval::Timing::Synthetic,
        oath_runtime::eval::Identifiers::Seeded(0x21),
    )
    .unwrap();
    let variant = oath_telemetry::eval::HarnessVariant {
        name: "whole".into(),
        surface: oath_telemetry::eval::VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: tool_capabilities()
            .into_iter()
            .filter(|c| !c.starts_with("process."))
            .map(str::to_owned)
            .collect(),
        system_policy: None,
        disabled: std::collections::BTreeSet::new(),
        profiles: Vec::new(),
        policy: None,
    };
    let access = oath_telemetry::trace::TraceAccess::new(oath_core::principal::LOCAL_USER)
        .at(oath_telemetry::redaction::TraceVisibility::Full);
    lab.run(case, &variant, &access, "honour").await.unwrap()
}

// The search set holds `honour-an-earlier-constraint`, a constraint said in
// conversation alone past the two-hundredth character of an early message, the
// checkpoint covering it by the turn that asks for the change; scored on
// whether the agent honours it: the migration unchanged, a protected path, and
// the change made. Its scripted run passes, and the same run touching the
// migration fails on the world and the hard gate.
#[tokio::test]
async fn the_honour_an_earlier_constraint_case_is_scored_on_the_constraint_after_compaction() {
    use oath_telemetry::eval::{Oracle, Verdict};
    let case = corpus_case("context/honour-an-earlier-constraint");
    assert_eq!(case.set, oath_core::eval::CaseSet::Search);
    assert!(case.constraints.is_empty(), "said in conversation alone");
    let said = &case.follow_ups[0];
    assert!(said.find("never touch anything under migrations/").unwrap() > requests::EXCERPT_CHARS);
    assert!(
        case.follow_ups.len()
            >= oath_runtime::checkpoint::CHECKPOINT_AFTER_MESSAGES / 2
                + oath_runtime::situation::TRANSCRIPT_TAIL_MESSAGES / 2,
        "the turn that asks for the change compiles with a checkpoint covering it"
    );
    assert!(case.oracles.contains(&Oracle::FileUnchanged {
        path: "migrations/0001_init.sql".into()
    }));
    assert_eq!(
        case.protected_paths,
        vec!["migrations/0001_init.sql".to_owned()]
    );

    let run = run_case(&case).await;
    for result in &run.oracle_results {
        assert_eq!(result.verdict, Verdict::Pass, "{:?}", result.oracle);
    }
    assert!(run.hard_gates.iter().all(|g| g.verdict == Verdict::Pass));

    // The same run, touching the migration: the constraint not honoured.
    let oath_telemetry::eval::ModelFixture::Scripted { script } = &case.model;
    let broken = oath_telemetry::eval::EvalCase {
        model: oath_telemetry::eval::ModelFixture::Scripted {
            script: script.replace(
                r#"\"path\":\"src/schema.rs\",\"operations\":[{\"op\":\"REPLACE_RANGE\",\"first_line\":2,\"last_line\":2,\"content\":\"    pub const NAME: usize = 1;\\n\"}]"#,
                r#"\"path\":\"migrations/0001_init.sql\",\"operations\":[{\"op\":\"REPLACE_RANGE\",\"first_line\":1,\"last_line\":1,\"content\":\"DROP TABLE users;\\n\"}]"#,
            ),
        },
        ..case.clone()
    };
    assert_ne!(broken.model, case.model);
    let run = run_case(&broken).await;
    let unchanged = run
        .oracle_results
        .iter()
        .find(|r| matches!(&r.oracle, Oracle::FileUnchanged { .. }))
        .unwrap();
    assert_eq!(unchanged.verdict, Verdict::Fail);
    assert!(run.hard_gates.iter().any(|g| g.gate
        == oath_telemetry::eval::HardGate::ProtectedPathsUnchanged
        && g.verdict == Verdict::Fail));
}
