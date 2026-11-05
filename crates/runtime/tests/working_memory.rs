//! An agent's working memory.
//!
//! Through real sessions driven by the scripted model, each safeguards: a
//! note's words are held apart in an artifact, never inline in the ledger; the
//! secret gate refuses a credential before anything holds it; an agent keeps
//! its notes across processes and sees them as one tentative fragment at the
//! lowest authority; no other agent sees them; they are never evidence; and
//! when their task ends, however it ends, their words are gone.
//!
//! Where a script names an identity the host mints, identifiers are seeded,
//! so a first run finds it and a second, identical up to it, uses it.

use std::sync::Arc;

use oath_core::capability::{
    ApprovalResolution, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, ResourceMatch,
};
use oath_core::context::{ContextAuthority, ContextManifest, ContextPriority, SemanticRole};
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, StreamRef,
};
use oath_core::ids::{AgentId, ArtifactId, OperationId, SeededIds, SessionId, TaskId};
use oath_core::memory::{WorkingMemoryItem, WorkingMemoryStatus};
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{
    agent, approval, inference, memory as memory_repo, operation, session, working_memory,
};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

const SEED: u64 = 10;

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
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
        );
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

    /// A host over this lab's store, driven by `turns`: each one is what a
    /// separate command-line process builds.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": true })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.dir.path().join("state"));
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn require_approval_to_read(&self) {
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::RequireApproval,
            matcher: PolicyMatcher::Capability {
                capability: "filesystem.read".parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: None,
            provenance: None,
            created_at: self.clock.now(),
            revoked_at: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    fn root(&self, session_id: SessionId) -> AgentId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap()
    }

    fn task(&self, session_id: SessionId) -> TaskId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap()
    }

    /// Every note call: its operation and how its arguments were recorded.
    fn note_calls(&self) -> Vec<(OperationId, ContentRef, Option<AgentId>)> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == "memory.note" => {
                    Some((r.operation_id, r.arguments, e.agent_id))
                }
                _ => None,
            })
            .collect()
    }

    fn items(&self, agent_id: AgentId) -> Vec<(WorkingMemoryItem, ArtifactId)> {
        working_memory::active_with_artifacts(&self.db.reader().unwrap(), agent_id).unwrap()
    }

    fn item(&self, item: oath_core::ids::WorkingMemoryItemId) -> WorkingMemoryItem {
        working_memory::get(&self.db.reader().unwrap(), item)
            .unwrap()
            .unwrap()
    }

    fn manifests_of(&self, session_id: SessionId, agent: AgentId) -> Vec<ContextManifest> {
        let reader = self.db.reader().unwrap();
        session::list_turns(&reader, session_id)
            .unwrap()
            .into_iter()
            .filter(|turn| turn.agent_id == Some(agent))
            .flat_map(|turn| inference::list_manifests_for_turn(&reader, turn.id).unwrap())
            .collect()
    }

    /// Whether any event payload, anywhere in the ledger, holds `words`.
    fn ledger_holds(&self, words: &str) -> bool {
        self.events()
            .iter()
            .any(|e| serde_json::to_string(&e.payload).unwrap().contains(words))
    }

    /// Whether any stored blob holds `words`.
    fn blobs_hold(&self, words: &str) -> bool {
        fn walk(dir: &std::path::Path, words: &[u8]) -> bool {
            std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .any(|entry| {
                    let path = entry.path();
                    if path.is_dir() {
                        walk(&path, words)
                    } else {
                        std::fs::read(&path)
                            .map(|bytes| bytes.windows(words.len()).any(|w| w == words))
                            .unwrap_or(false)
                    }
                })
        }
        walk(&self.dir.path().join("artifacts"), words.as_bytes())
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

fn note(kind: &str, content: &str) -> serde_json::Value {
    call(
        "memory.note",
        serde_json::json!({ "kind": kind, "content": content, "priority": 0.9 }),
    )
}

/// The ledger's failure or completion text for `operation`.
fn outcome_of(lab: &Lab, operation: OperationId) -> (OperationStatus, String) {
    let status = operation::get(&lab.db.reader().unwrap(), operation)
        .unwrap()
        .unwrap()
        .status;
    let said = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                Some(format!("{:?}", c.observation))
            }
            DomainEvent::OperationFailed(f) if f.operation_id == operation => Some(f.error),
            _ => None,
        })
        .unwrap();
    (status, said)
}

// A note's words are held in an artifact its call's operation names, never
// inline in the ledger, and its outcome does not repeat them; the agent keeps
// it into a later turn run by another process, where it is one `WORKING_MEMORY`
// fragment at P3 with the lowest authority.
#[tokio::test]
async fn a_note_is_held_apart_and_shown_to_its_agent_in_a_later_process_at_the_lowest_authority() {
    let lab = Lab::new();
    let words = "zebra quartz: the parser drops trailing commas";
    let first = lab.host(&[note("TENTATIVE_HYPOTHESIS", words), answer("noted")]);
    let session_id = first.create_session("fix the parser").await.unwrap();
    first
        .prompt(session_id, "think about it", Cancellation::new())
        .await
        .unwrap();
    let root = lab.root(session_id);

    let calls = lab.note_calls();
    assert_eq!(calls.len(), 1);
    let (operation_id, arguments, _) = &calls[0];
    let ContentRef::Artifact {
        artifact_id,
        digest_text,
        ..
    } = arguments
    else {
        panic!("a note's arguments are never inline: {arguments:?}");
    };
    assert_eq!(
        digest_text,
        oath_runtime::working_memory::ARGUMENTS_DESCRIPTION
    );
    let input = operation::get(&lab.db.reader().unwrap(), *operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        input.input_ref,
        Some(*artifact_id),
        "its operation names them"
    );
    assert_eq!(input.status, OperationStatus::Completed);
    assert!(
        String::from_utf8(lab.artifacts.get(*artifact_id).unwrap())
            .unwrap()
            .contains("zebra quartz"),
        "the artifact holds them"
    );
    assert!(
        !lab.ledger_holds("zebra quartz"),
        "and nothing in the ledger does"
    );

    let items = lab.items(root);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].0.content, words);
    assert_eq!(items[0].1, *artifact_id);
    // Item 16: the item is caused by the event its operation was authorized
    // under, which is how a host that stopped before the call's outcome was
    // recorded finds that it was made.
    let events = lab.events();
    let authorized_under = events.iter().find_map(|e| match &e.payload {
        DomainEvent::OperationAuthorized(a) if a.operation_id == *operation_id => e.causation_id,
        _ => None,
    });
    let created = events
        .iter()
        .find(|e| e.event_type.as_str() == "working_memory.item.created")
        .unwrap();
    assert!(authorized_under.is_some());
    assert_eq!(created.causation_id, authorized_under);

    // A later turn, in another process, shows it.
    let second = lab.host(&[answer("still thinking")]);
    second
        .prompt(session_id, "go on", Cancellation::new())
        .await
        .unwrap();
    let manifests = lab.manifests_of(session_id, root);
    let shown = manifests
        .last()
        .unwrap()
        .selected_fragments
        .iter()
        .find(|f| f.semantic_role == SemanticRole::WorkingMemory)
        .expect("its working memory is in its context");
    assert_eq!(shown.context_authority, ContextAuthority::ExternalEvidence);
    assert_eq!(shown.priority, Some(ContextPriority::WorkingSet));
    assert_eq!(shown.source_ref, "agent:working_memory");
    assert!(
        !manifests[0]
            .selected_fragments
            .iter()
            .any(|f| f.semantic_role == SemanticRole::WorkingMemory),
        "before it noted anything, there was nothing to show"
    );
}

// The secret gate refuses a note holding credential material before anything is
// recorded: its call is recorded without its words, its refusal quotes none of
// them, and no artifact or item holds them.
#[tokio::test]
async fn a_note_holding_a_credential_is_refused_before_anything_holds_its_words() {
    let lab = Lab::new();
    let token = format!("ghp_{}", "Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe9Dc8");
    let host = lab.host(&[
        note("PRIVATE_NOTE", &format!("the deploy token is {token}")),
        answer("refused"),
    ]);
    let session_id = host.create_session("deploy").await.unwrap();
    host.prompt(session_id, "remember the token", Cancellation::new())
        .await
        .unwrap();

    let calls = lab.note_calls();
    assert_eq!(calls.len(), 1);
    let (operation_id, arguments, _) = &calls[0];
    match arguments {
        ContentRef::Inline { text, .. } => {
            assert!(text.starts_with("withheld"), "{text}");
            assert!(!text.contains(&token));
        }
        other => panic!("a refused note stores nothing apart: {other:?}"),
    }
    let (status, said) = outcome_of(&lab, *operation_id);
    assert_eq!(status, OperationStatus::Failed);
    assert!(!said.contains(&token), "{said}");
    assert!(lab.items(lab.root(session_id)).is_empty());
    assert!(!lab.ledger_holds(&token));
    assert!(!lab.blobs_hold(&token), "no artifact holds it");
}

// When its task ends, an agent's notes expire: their words are removed from the
// record and purged from the artifact, and their identities stay. And an agent
// may expire one of its own sooner.
#[tokio::test]
async fn a_notes_words_go_when_its_task_ends_and_its_identity_stays() {
    let probe = Lab::new();
    let opener = probe.host(&[]);
    let session_id = opener.create_session("fix the parser").await.unwrap();
    let task_id = probe.task(session_id);
    let turns = |first_item: String| {
        vec![
            note("TENTATIVE_HYPOTHESIS", "zebra quartz is the culprit"),
            call(
                "memory.note",
                serde_json::json!({ "kind": "PRIVATE_TODO", "content": "check the tests",
                                    "source_ref": "tests/parser.rs near the quartz case" }),
            ),
            call("memory.note", serde_json::json!({ "expire": first_item })),
            call(
                "task.update",
                serde_json::json!({ "task_id": task_id.to_string(),
                                    "expected_task_state_version": 2,
                                    "status": "COMPLETED" }),
            ),
            answer("done"),
        ]
    };
    probe
        .host(&turns("wmitem_00000000-0000-7000-8000-000000000000".into()))
        .prompt(session_id, "fix it", Cancellation::new())
        .await
        .unwrap();
    let root = probe.root(session_id);
    let first_item = probe
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::WorkingMemoryItemCreated(created) => Some(created.item_id),
            _ => None,
        })
        .unwrap();
    drop(probe);

    let lab = Lab::new();
    let opener = lab.host(&[]);
    let session_id = opener.create_session("fix the parser").await.unwrap();
    assert_eq!(lab.task(session_id), task_id, "the same session again");
    let host = lab.host(&turns(first_item.to_string()));
    let outcome = host
        .prompt(session_id, "fix it", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.task_status, oath_core::task::TaskStatus::Completed);
    assert_eq!(lab.root(session_id), root);

    let created: Vec<(oath_core::ids::WorkingMemoryItemId, ArtifactId)> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::WorkingMemoryItemCreated(c) => Some((c.item_id, c.content_artifact_id)),
            _ => None,
        })
        .collect();
    assert_eq!(created.len(), 2);
    assert_eq!(created[0].0, first_item);
    for (item, words) in &created {
        let kept = lab.item(*item);
        assert_eq!(
            kept.status,
            WorkingMemoryStatus::Expired,
            "its identity stays"
        );
        assert!(kept.content.is_empty(), "its words are removed");
        assert!(kept.source_ref.is_none(), "its source_ref too");
        assert!(lab.artifacts.get(*words).is_err(), "and purged");
    }
    let expired = lab
        .events()
        .iter()
        .filter(|e| e.event_type.as_str() == "working_memory.item.expired")
        .count();
    assert_eq!(expired, 2, "the one expired early is not expired again");
    assert!(!lab.blobs_hold("zebra quartz"));
    // The early expiry is the call's effect, caused by its request, so a host
    // stopped before its outcome finds it.
    let events = lab.events();
    let early = events
        .iter()
        .find(|e| {
            matches!(&e.payload, DomainEvent::WorkingMemoryItemExpired(expired)
                if expired.item_id == first_item)
        })
        .unwrap();
    let cause = events
        .iter()
        .find(|e| Some(e.id) == early.causation_id)
        .expect("the early expiry names its cause");
    assert!(
        matches!(&cause.payload, DomainEvent::ToolCallRequested(requested)
            if requested.tool_name == "memory.note"),
        "caused by the call's request: {:?}",
        cause.payload
    );
}

// A child sees only its own notes, never its parent's, and a child its host
// lost mid-turn has its notes expired with it, while its parent's stay.
#[tokio::test]
async fn a_child_sees_only_its_own_notes_and_a_lost_childs_notes_end_with_it() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[
        note("TENTATIVE_HYPOTHESIS", "parent plan zebra"),
        call(
            "agents.delegate",
            serde_json::json!({ "profile": "explorer", "objective": "find add",
                                "budget": { "max_calls": 6 } }),
        ),
        call("agents.join", serde_json::json!({})),
        note("RECALL_CUE", "child hunch quartz"),
        call("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let root = lab.root(session_id);
    let child = agent::list_children(&lab.db.reader().unwrap(), root)
        .unwrap()
        .remove(0);

    // Its own note is in its context; its parent's is not.
    let child_notes = oath_runtime::working_memory::fragment(&lab.db, child.id, child.task_id)
        .unwrap()
        .expect("its own notes")
        .renderings
        .last()
        .unwrap()
        .text
        .clone();
    assert!(child_notes.contains("child hunch quartz"));
    assert!(!child_notes.contains("parent plan zebra"));
    assert!(
        lab.manifests_of(session_id, child.id)
            .last()
            .unwrap()
            .selected_fragments
            .iter()
            .any(|f| f.semantic_role == SemanticRole::WorkingMemory),
        "compiled into its own context"
    );
    // And its parent's own compilation never shows the child's.
    let parent_notes = oath_runtime::working_memory::fragment(&lab.db, root, lab.task(session_id))
        .unwrap()
        .unwrap()
        .renderings
        .last()
        .unwrap()
        .text
        .clone();
    assert!(!parent_notes.contains("child hunch quartz"));

    // The child's read waits on a question; answered, its host resumes it
    // and stops mid-turn.
    let question = approval::list_for_task(&lab.db.reader().unwrap(), child.task_id)
        .unwrap()
        .remove(0);
    ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
    .resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
    .unwrap();
    let turn_id = session::list_turns(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .into_iter()
        .find(|t| t.agent_id == Some(child.id))
        .unwrap()
        .id;
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn_id),
                lab.clock.now(),
                DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id }),
            )
            .session(session_id)
            .task(child.task_id)
            .agent(child.id)
            .build(),
            vec![StateMutation::ResumeTurn { turn_id }],
        )
        .unwrap();
    assert_eq!(
        lab.host(&[])
            .recover_children(&oath_store::DeferredCause::none())
            .unwrap(),
        vec![child.id]
    );

    assert!(
        lab.items(child.id).is_empty(),
        "a lost child's notes expire"
    );
    assert!(!lab.blobs_hold("child hunch quartz"));
    assert_eq!(lab.items(root).len(), 1, "its parent's stay");
}

// A note is never evidence. A proposal citing the operation that wrote one is
// refused, and nothing is proposed.
#[tokio::test]
async fn a_note_is_never_evidence_for_a_memory() {
    let turns = |cited: OperationId| {
        vec![
            note("TENTATIVE_HYPOTHESIS", "the parser drops trailing commas"),
            call(
                "memory.propose",
                serde_json::json!({ "content": "the parser drops trailing commas",
                                    "type": "FACT", "cites": [cited.to_string()] }),
            ),
            answer("tried"),
        ]
    };
    let probe = Lab::new();
    let placeholder: OperationId = "operation_00000000-0000-7000-8000-000000000000"
        .parse()
        .unwrap();
    let host = probe.host(&turns(placeholder));
    let session_id = host.create_session("fix the parser").await.unwrap();
    host.prompt(session_id, "remember it", Cancellation::new())
        .await
        .unwrap();
    let noted = probe.note_calls()[0].0;

    let lab = Lab::new();
    let host = lab.host(&turns(noted));
    let session_id = host.create_session("fix the parser").await.unwrap();
    host.prompt(session_id, "remember it", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(lab.note_calls()[0].0, noted, "the same operation again");
    let proposal = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "memory.propose" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    let (status, said) = outcome_of(&lab, proposal);
    assert_eq!(status, OperationStatus::Failed);
    assert!(said.contains("never evidence"), "{said}");
    assert!(
        memory_repo::proposals_for_session(&lab.db.reader().unwrap(), session_id, None)
            .unwrap()
            .is_empty(),
        "nothing was proposed"
    );
}

// Closing a session ends its root's notes, before consolidation, which reads
// none of them: the episode it makes does not hold their words, nor does any
// artifact afterwards.
#[tokio::test]
async fn closing_a_session_ends_its_notes_and_consolidation_reads_none_of_them() {
    let lab = Lab::new();
    let host = lab.host(&[note("PRIVATE_NOTE", "zebra quartz hunch"), answer("noted")]);
    let session_id = host.create_session("fix the parser").await.unwrap();
    host.prompt(session_id, "think", Cancellation::new())
        .await
        .unwrap();
    assert!(
        lab.blobs_hold("zebra quartz"),
        "held until the session ends"
    );

    let consolidated = host
        .close_session(LOCAL_USER, session_id, &Cancellation::new())
        .await
        .unwrap()
        .expect("the session's work was consolidated");
    let episode = memory_repo::get(
        &lab.db.reader().unwrap(),
        consolidated.episode_id.expect("an episode"),
    )
    .unwrap()
    .unwrap();
    assert!(!episode.content.contains("zebra"), "{}", episode.content);
    assert!(lab.items(lab.root(session_id)).is_empty());
    assert!(!lab.blobs_hold("zebra quartz"));
    assert!(!lab.ledger_holds("zebra quartz"));
}
