//! Running a child and joining it.
//!
//! Through real sessions driven by the scripted model, one script for every
//! agent in the session, answered in the order the host asks: a child runs
//! while its parent waits, completes by the same rule as any task, and its
//! result is recorded by the host and reaches the parent as a subagent's
//! inference; its context is its contract and its own past, never its
//! parent's transcript; and a child that does not complete still ends, with a
//! result that says so.
//!
//! A child completes with `task.update`, which names its task. Identifiers
//! are seeded, so a first run finds the child's task identifier and a second,
//! identical up to the child's admission, uses it.

use std::sync::Arc;

use oath_core::agent::{AgentResultStatus, AgentStatus, EpistemicType};
use oath_core::capability::GrantSubject;
use oath_core::context::{ContextManifest, SemanticRole};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{AgentId, SeededIds, SessionId, TaskId};
use oath_core::session::LoopOutcome;
use oath_core::task::TaskStatus;
use oath_core::time::{FixedClock, Timestamp};
use oath_core::workspace::WorkspaceStatus;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime, TurnOutcome,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, grant, inference, session, task, workspace};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

const SEED: u64 = 8;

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

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    fn root(&self, session_id: SessionId) -> AgentId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap()
    }

    fn only_child(&self, session_id: SessionId) -> oath_core::agent::AgentInstance {
        let children =
            agent::list_children(&self.db.reader().unwrap(), self.root(session_id)).unwrap();
        assert_eq!(children.len(), 1, "one child");
        children.into_iter().next().unwrap()
    }

    /// The leases `agent` began, as they stand now.
    fn leases_of(
        &self,
        session_id: SessionId,
        agent: AgentId,
    ) -> Vec<oath_core::inference::RouteLease> {
        self.events(session_id)
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::RouteLeaseStarted(started)
                    if started.lease.agent_id == Some(agent) =>
                {
                    Some(started.lease.id)
                }
                _ => None,
            })
            .map(|id| {
                oath_store::repository::catalog::get_lease(&self.db.reader().unwrap(), id)
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }

    /// The manifests of every model call `agent` made, in order.
    fn manifests_of(&self, session_id: SessionId, agent: AgentId) -> Vec<ContextManifest> {
        let reader = self.db.reader().unwrap();
        session::list_turns(&reader, session_id)
            .unwrap()
            .into_iter()
            .filter(|turn| turn.agent_id == Some(agent))
            .flat_map(|turn| inference::list_manifests_for_turn(&reader, turn.id).unwrap())
            .collect()
    }

    /// What `agent`'s call of `tool` was told, the last time it called it.
    fn observation(&self, session_id: SessionId, agent: AgentId, tool: &str) -> String {
        let events = self.events(session_id);
        let operation = events
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r)
                    if r.tool_name == tool && e.agent_id == Some(agent) =>
                {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{tool} was called"));
        events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                    Some(match &c.observation {
                        ContentRef::Inline { text, .. } => text.clone(),
                        ContentRef::Artifact { artifact_id, .. } => {
                            String::from_utf8(self.artifacts.get(*artifact_id).unwrap()).unwrap()
                        }
                    })
                }
                DomainEvent::OperationFailed(f) if f.operation_id == operation => {
                    panic!("{tool} failed: {}", f.error)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{tool} completed"))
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

fn explore() -> serde_json::Value {
    call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find where add is defined",
                            "success_criteria": ["the file is named"],
                            "budget": { "max_calls": 6 } }),
    )
}

/// A child's two closing answers: delivering its result and, in the same
/// answer, completing its task at the version it saw, then a closing word.
fn complete(task_id: TaskId, result: serde_json::Value) -> [serde_json::Value; 2] {
    [
        serde_json::json!({
            "kind": "RESPOND",
            "finish_reason": "TOOL_CALL",
            "items": [
                { "kind": "STRUCTURED_OUTPUT", "value": result },
                { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
                  "arguments": serde_json::json!({ "task_id": task_id.to_string(),
                                                   "expected_task_state_version": 2,
                                                   "status": "COMPLETED" }).to_string() }
            ]
        }),
        serde_json::json!({
            "kind": "RESPOND",
            "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }]
        }),
    ]
}

/// The result a child delivers: one finding citing an event that exists
/// nowhere in the session.
fn found() -> serde_json::Value {
    serde_json::json!({
        "summary": "add is defined in src/lib.rs",
        "findings": [{
            "claim": "src/lib.rs defines add",
            "epistemic_type": "OBSERVATION",
            "evidence": [{ "kind": "EVENT", "id": "event_00000000-0000-7000-8000-00000000ffff" }]
        }],
        "unresolved": ["whether add is tested"]
    })
}

/// Run `prompts` in a fresh session over the script `turns` builds from the
/// child's task identifier, after a first run that finds it.
async fn run(
    goal: &str,
    prompts: &[&str],
    turns: impl Fn(TaskId) -> Vec<serde_json::Value>,
) -> (Lab, SessionId, Vec<TurnOutcome>) {
    let placeholder: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let probe = Lab::new();
    let host = probe.host(&turns(placeholder));
    let session_id = host.create_session(goal).await.unwrap();
    for prompt in prompts {
        let _ = host.prompt(session_id, prompt, Cancellation::new()).await;
    }
    let child_task = probe.only_child(session_id).task_id;

    let lab = Lab::new();
    let host = lab.host(&turns(child_task));
    let session_id = host.create_session(goal).await.unwrap();
    let mut outcomes = Vec::new();
    for prompt in prompts {
        outcomes.push(
            host.prompt(session_id, prompt, Cancellation::new())
                .await
                .unwrap(),
        );
    }
    assert_eq!(
        lab.only_child(session_id).task_id,
        child_task,
        "the second run admitted the same child"
    );
    (lab, session_id, outcomes)
}

// What the session is called is for its own agent to say: a child is told so, and the session keeps the name
// it has.
#[tokio::test]
async fn a_child_does_not_name_the_session() {
    let (lab, session_id, outcomes) = run("understand add", &["find add"], |child_task| {
        let names = serde_json::json!({ "task_id": child_task.to_string(),
                                        "expected_task_state_version": 2, "title": "Mine" });
        let mut turns = vec![
            explore(),
            call("agents.join", serde_json::json!({})),
            call("task.update", names),
        ];
        turns.extend(complete(child_task, found()));
        turns.push(answer("add is in src/lib.rs"));
        turns
    })
    .await;
    assert_eq!(outcomes[0].outcome, LoopOutcome::TurnComplete);
    let child = lab.only_child(session_id);
    assert_eq!(child.status, AgentStatus::Completed, "it goes on");
    let reader = lab.db.reader().unwrap();
    let record = oath_store::repository::session::get(&reader, session_id);
    let title = record.unwrap().unwrap().title.unwrap();
    assert_eq!(title.called(), Some("find add"));
    assert_eq!(title.agent, None);
}

// A parent that joins waits; the child runs, completes its task by
// `task.update`, delivers its result; the host records the result it composes,
// ends the child and releases what it held; and the parent resumes with the
// result as its join's observation.
#[tokio::test]
async fn a_joined_child_runs_completes_and_its_result_resumes_the_waiting_parent() {
    let (lab, session_id, outcomes) = run("understand add", &["find add"], |child_task| {
        let mut turns = vec![explore(), call("agents.join", serde_json::json!({}))];
        turns.extend(complete(child_task, found()));
        turns.push(answer("add is in src/lib.rs"));
        turns
    })
    .await;
    let outcome = &outcomes[0];
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("add is in src/lib.rs")
    );

    let child = lab.only_child(session_id);
    assert_eq!(child.status, AgentStatus::Completed);
    let reader = lab.db.reader().unwrap();
    assert_eq!(
        task::get_state(&reader, child.task_id)
            .unwrap()
            .unwrap()
            .status,
        TaskStatus::Completed,
        "completed by the same rule as any task"
    );

    // The result the host composed from what the child delivered.
    let result = agent::result_for_agent(&reader, child.id).unwrap().unwrap();
    assert_eq!(result.status, AgentResultStatus::Completed);
    assert_eq!(result.summary, "add is defined in src/lib.rs");
    assert_eq!(result.unresolved, vec!["whether add is tested".to_owned()]);
    assert_eq!(result.findings.len(), 1);
    let finding = &result.findings[0];
    assert_eq!(finding.epistemic_type, EpistemicType::Observation);
    assert!(
        finding.evidence_refs.is_empty(),
        "an event the session never recorded is not evidence"
    );
    assert_eq!(
        finding.unresolved_evidence, 1,
        "and is counted as unresolved"
    );
    assert!(
        lab.artifacts.get(result.artifact_id).is_ok(),
        "stored whole"
    );

    // Ended: its grants revoked, its view discarded, its budget released.
    assert!(
        grant::list_active_for_subject(&reader, GrantSubject::Agent(child.id))
            .unwrap()
            .is_empty()
    );
    let view = workspace::get(&reader, child.workspace_id.unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(view.status, WorkspaceStatus::Discarded);
    let events = lab.events(session_id);
    let lifecycle: Vec<&str> = events
        .iter()
        .map(|e| e.event_type.as_str())
        .filter(|n| {
            matches!(
                *n,
                "agent.admitted"
                    | "agent.started"
                    | "agent.ended"
                    | "budget.released"
                    | "agent.result.recorded"
            )
        })
        .collect();
    assert_eq!(
        lifecycle,
        vec![
            "agent.admitted",
            "agent.started",
            "agent.ended",
            "budget.released",
            "agent.result.recorded"
        ]
    );

    // The parent waited on the child, by name.
    assert!(events.iter().any(|e| matches!(&e.payload,
        DomainEvent::TurnWaiting(w) if w.agent_ids == vec![child.id])));

    // The child held a lease of its own for its task, which its task's
    // completion ended; its parent's is its parent's.
    let leases = lab.leases_of(session_id, child.id);
    assert_eq!(leases.len(), 1, "{leases:?}");
    assert_eq!(leases[0].task_id, Some(child.task_id));
    assert_eq!(
        leases[0].end_reason,
        Some(oath_core::inference::LeaseEndReason::TaskEnded)
    );
    let parents = lab.leases_of(session_id, lab.root(session_id));
    assert_eq!(parents.len(), 1);
    assert_ne!(parents[0].task_id, leases[0].task_id);

    // And resumed with the result as its join's observation, compiled as a
    // subagent's result rather than as anything with more standing.
    let root = lab.root(session_id);
    let seen = lab.observation(session_id, root, "agents.join");
    assert!(seen.contains("add is defined in src/lib.rs"), "{seen}");
    assert!(seen.contains("1 could not be found"), "{seen}");
    let last = lab.manifests_of(session_id, root).pop().unwrap();
    assert!(
        last.selected_fragments
            .iter()
            .any(|f| f.semantic_role == SemanticRole::AgentResult),
        "{:?}",
        last.selected_fragments
    );
}

// A parent whose answer would end its turn while a child it delegated has not
// ended does not end; the host joins for it, and the turn resumes with the
// child's result.
#[tokio::test]
async fn a_turn_that_would_end_with_a_child_running_is_joined_by_the_host() {
    let (lab, session_id, outcomes) = run("understand add", &["find add"], |child_task| {
        let mut turns = vec![explore(), answer("I have asked a child to look")];
        turns.extend(complete(child_task, found()));
        turns.push(answer("it is in src/lib.rs"));
        turns
    })
    .await;
    assert_eq!(
        outcomes[0].assistant_message.as_deref(),
        Some("it is in src/lib.rs")
    );
    let root = lab.root(session_id);
    let seen = lab.observation(session_id, root, "agents.join");
    assert!(seen.contains("add is defined in src/lib.rs"), "{seen}");
    assert_eq!(lab.only_child(session_id).status, AgentStatus::Completed);
}

// A child's context is its contract, as its current intent, and its own past;
// it never sees its parent's transcript, and its history tools read only its
// own events.
#[tokio::test]
async fn a_child_sees_its_contract_and_its_own_past_and_never_its_parents_transcript() {
    let (lab, session_id, _) = run(
        "understand add",
        &["the zebra is purple", "find add"],
        |child_task| {
            let mut turns = vec![
                answer("noted"),
                explore(),
                answer("a child is looking"),
                call("history.search", serde_json::json!({ "query": "zebra" })),
            ];
            turns.extend(complete(child_task, found()));
            turns.push(answer("done"));
            turns
        },
    )
    .await;
    let child = lab.only_child(session_id);
    let root = lab.root(session_id);

    let manifests = lab.manifests_of(session_id, child.id);
    assert!(!manifests.is_empty());
    for manifest in &manifests {
        assert!(
            manifest
                .selected_fragments
                .iter()
                .any(|f| f.semantic_role == SemanticRole::AgentContract
                    && f.source_ref == "turn:contract"),
            "its contract is its intent"
        );
        assert!(
            !manifest
                .selected_fragments
                .iter()
                .any(|f| f.source_ref == "session:transcript"),
            "no transcript of its parent's"
        );
    }
    // Its parent's, for contrast, carries the conversation so far.
    assert!(lab.manifests_of(session_id, root).iter().any(|m| {
        m.selected_fragments
            .iter()
            .any(|f| f.source_ref == "session:transcript")
    }));

    let searched = lab.observation(session_id, child.id, "history.search");
    assert!(!searched.contains("purple"), "{searched}");
    assert!(
        searched.starts_with("1 matching"),
        "only its own call matches: {searched}"
    );
}

// A child that stops without completing its task still ends, and the result the
// host records says it failed and why; the parent is resumed with that, not
// left waiting.
#[tokio::test]
async fn a_child_that_does_not_complete_ends_failed_and_its_parent_hears_so() {
    let lab = Lab::new();
    let host = lab.host(&[
        explore(),
        call("agents.join", serde_json::json!({})),
        answer("I looked but found nothing"),
        answer("the child could not finish"),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("the child could not finish")
    );

    let child = lab.only_child(session_id);
    assert_eq!(child.status, AgentStatus::Failed);
    let reader = lab.db.reader().unwrap();
    assert_eq!(
        task::get_state(&reader, child.task_id)
            .unwrap()
            .unwrap()
            .status,
        TaskStatus::Failed
    );
    let result = agent::result_for_agent(&reader, child.id).unwrap().unwrap();
    assert_eq!(result.status, AgentResultStatus::Failed);
    assert!(
        result.summary.contains("without completing"),
        "{}",
        result.summary
    );
    let seen = lab.observation(session_id, lab.root(session_id), "agents.join");
    assert!(seen.contains("FAILED"), "{seen}");
    // Its lease ends with it, though its own turn left its task open.
    let leases = lab.leases_of(session_id, child.id);
    assert_eq!(leases.len(), 1, "{leases:?}");
    assert_eq!(
        leases[0].end_reason,
        Some(oath_core::inference::LeaseEndReason::TaskEnded)
    );
}

// A task with a result schema completes only with its result delivered.
// Proposing COMPLETED before delivering is refused and says why; delivering and
// proposing in the same answer, at the version the answer saw, completes it,
// since the answer's own delivery is not what makes a proposal stale.
#[tokio::test]
async fn a_schema_task_completes_only_with_its_result_delivered() {
    for (deliver, completes) in [(false, false), (true, true)] {
        let lab = Lab::new();
        let opener = lab.host(&[]);
        let session_id = opener
            .create_session_with(
                None,
                oath_runtime::InitialTask::new("name the file")
                    .with_result_schema(oath_runtime::agents::result_schema(None)),
            )
            .await
            .unwrap();
        let task_id = session::get(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let first = if deliver {
            complete(task_id, found())[0].clone()
        } else {
            call(
                "task.update",
                serde_json::json!({ "task_id": task_id.to_string(),
                                    "expected_task_state_version": 2,
                                    "status": "COMPLETED" }),
            )
        };
        let host = lab.host(&[first, answer("done")]);
        let outcome = host
            .prompt(session_id, "name it", Cancellation::new())
            .await
            .unwrap();
        let status = task::get_state(&lab.db.reader().unwrap(), task_id)
            .unwrap()
            .unwrap()
            .status;
        assert_eq!(status == TaskStatus::Completed, completes, "{outcome:?}");
        if !deliver {
            // Refused, so the turn ended without a deliverable, which a
            // schema-bearing turn may not (`MISSING`).
            let failure = outcome.failure.expect("the turn failed");
            assert!(failure.contains("structured value"), "{failure}");
        }
    }
}

/// A one-pixel PNG.
const ONE_PIXEL: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x64, 0xF8, 0xCF, 0x50,
    0x0F, 0x00, 0x03, 0x86, 0x01, 0x80, 0x5A, 0x34, 0x7D, 0x6B, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

impl Lab {
    /// A host whose one scripted deployment takes an image.
    fn seeing(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({
                    "turns": turns, "structured_output": true, "modalities": ["TEXT", "IMAGE"]
                })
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

    /// An image of `session_id`, as an execution's display is: stored, and
    /// referenced by the session's events.
    fn image_of(&self, session_id: SessionId) -> oath_core::ids::ArtifactId {
        self.image_classed(session_id, oath_core::sensitivity::Sensitivity::Normal)
    }

    /// As [`Self::image_of`], classed `sensitivity`.
    fn image_classed(
        &self,
        session_id: SessionId,
        sensitivity: oath_core::sensitivity::Sensitivity,
    ) -> oath_core::ids::ArtifactId {
        use oath_core::time::Clock as _;
        let id = self
            .artifacts
            .put(
                ONE_PIXEL,
                oath_store::artifact::PutRequest::new(
                    oath_core::artifact::ArtifactKind::Display,
                    "image/png",
                )
                .sensitivity(sensitivity),
            )
            .unwrap()
            .id;
        self.writer
            .commit(
                oath_core::event::NewEvent::builder(
                    oath_core::event::StreamRef::session(session_id),
                    self.clock.now(),
                    DomainEvent::UserMessageReceived(oath_core::event::UserMessageReceived {
                        files: Vec::new(),
                        integration_prompt: None,
                        integration_prompt_answer: None,
                        content: ContentRef::inline("here is a plot").unwrap(),
                        attachments: Vec::new(),
                    }),
                )
                .session(session_id)
                .artifact(oath_core::artifact::ArtifactRef::new(
                    id,
                    oath_core::artifact::ArtifactRole::Output,
                ))
                .build(),
                Vec::new(),
            )
            .unwrap();
        id
    }
}

// A child's `artifact.view` is decided by the `artifact.read` its parent
// delegated it, never by its parent's own.
// A child delegated without it is refused the view of an image of its session, as a
// denial, and shown nothing; a child delegated it views the same image, its next
// model call alone carrying it. A defect it would catch: the view decided as the
// session's root, or by the parent's grant, so a child could see what its parent
// chose not to hand it.
#[tokio::test]
async fn a_childs_view_is_decided_by_what_its_parent_delegated_it_never_by_its_parents_own() {
    let placeholder: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let turns = |first: TaskId, second: TaskId, image: oath_core::ids::ArtifactId| {
        let view = call("artifact.view", serde_json::json!({ "artifact_id": image }));
        let delegate = |capabilities: Option<&[&str]>| {
            let mut arguments = serde_json::json!({
                "profile": "explorer", "objective": "look at the plot",
                "success_criteria": ["the plot is described"],
                "budget": { "max_calls": 6 }
            });
            if let Some(capabilities) = capabilities {
                arguments["capabilities"] = serde_json::json!(capabilities);
            }
            call("agents.delegate", arguments)
        };
        let mut turns = vec![
            delegate(Some(&["filesystem.read"])),
            call("agents.join", serde_json::json!({})),
            view.clone(),
        ];
        turns.extend(complete(first, found()));
        turns.extend([
            delegate(None),
            call("agents.join", serde_json::json!({})),
            view,
        ]);
        turns.extend(complete(second, found()));
        turns.push(answer("one saw it"));
        turns
    };
    // A first run learns the two children's tasks.
    let probe = Lab::new();
    let session_id = probe.seeing(&[]).create_session("plots").await.unwrap();
    let image = probe.image_of(session_id);
    let host = probe.seeing(&turns(placeholder, placeholder, image));
    let _ = host.prompt(session_id, "look", Cancellation::new()).await;
    let learned: Vec<TaskId> =
        agent::list_children(&probe.db.reader().unwrap(), probe.root(session_id))
            .unwrap()
            .into_iter()
            .map(|child| child.task_id)
            .collect();
    assert_eq!(learned.len(), 2, "{learned:?}");

    let lab = Lab::new();
    let session_id = lab.seeing(&[]).create_session("plots").await.unwrap();
    let image = lab.image_of(session_id);
    let host = lab.seeing(&turns(learned[0], learned[1], image));
    let outcome = host
        .prompt(session_id, "look", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let children = agent::list_children(&lab.db.reader().unwrap(), lab.root(session_id)).unwrap();
    assert_eq!(
        children.iter().map(|c| c.task_id).collect::<Vec<_>>(),
        learned,
        "the second run admitted the same children"
    );
    let events = lab.events(session_id);
    let ending = |agent: AgentId| -> Result<String, String> {
        let operation = events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r)
                    if r.tool_name == "artifact.view" && e.agent_id == Some(agent) =>
                {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .expect("the child viewed");
        events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                    Some(Ok(format!("{:?}", c.observation)))
                }
                payload => payload
                    .operation_ending()
                    .filter(|(id, _, _)| *id == operation)
                    .map(|(_, _, error)| Err(error.to_owned())),
            })
            .expect("the view ended")
    };
    let refused = ending(children[0].id).expect_err("the child not delegated it is refused");
    assert!(
        refused.contains("artifact.read"),
        "refused for want of artifact.read: {refused}"
    );
    let shown = ending(children[1].id).expect("the child delegated it views");
    assert!(shown.contains("image/png, 1x1 pixels, viewed"), "{shown}");
    let carried = |agent: AgentId| {
        lab.manifests_of(session_id, agent).iter().any(|m| {
            m.selected_fragments
                .iter()
                .any(|f| f.reason.contains(&format!("with its IMAGE {image}")))
        })
    };
    assert!(!carried(children[0].id), "shown nothing");
    assert!(carried(children[1].id), "its next call carried the image");
    assert!(!carried(lab.root(session_id)), "the parent viewed nothing");
}

// A child's turn is routed as its parent's is. A child that views an image
// classed `SENSITIVE` on a route that stays on the host, the scripted model, is
// shown it, and its call that carries it asks routing for a local route; its
// parent, which viewed nothing, asks for none.
#[tokio::test]
async fn a_childs_call_carrying_a_sensitive_image_asks_for_a_local_route() {
    let placeholder: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let turns = |child: TaskId, image: oath_core::ids::ArtifactId| {
        let mut turns = vec![
            call(
                "agents.delegate",
                serde_json::json!({
                    "profile": "explorer", "objective": "look at the plot",
                    "success_criteria": ["the plot is described"],
                    "budget": { "max_calls": 6 }
                }),
            ),
            call("agents.join", serde_json::json!({})),
            call("artifact.view", serde_json::json!({ "artifact_id": image })),
        ];
        turns.extend(complete(child, found()));
        turns.push(answer("it saw it"));
        turns
    };
    let sensitive = oath_core::sensitivity::Sensitivity::Sensitive;
    let probe = Lab::new();
    let session_id = probe.seeing(&[]).create_session("plots").await.unwrap();
    let image = probe.image_classed(session_id, sensitive);
    let _ = probe
        .seeing(&turns(placeholder, image))
        .prompt(session_id, "look", Cancellation::new())
        .await;
    let learned = agent::list_children(&probe.db.reader().unwrap(), probe.root(session_id))
        .unwrap()[0]
        .task_id;

    let lab = Lab::new();
    let session_id = lab.seeing(&[]).create_session("plots").await.unwrap();
    let image = lab.image_classed(session_id, sensitive);
    let outcome = lab
        .seeing(&turns(learned, image))
        .prompt(session_id, "look", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let child =
        agent::list_children(&lab.db.reader().unwrap(), lab.root(session_id)).unwrap()[0].id;
    let asked = |agent: AgentId| -> Vec<(bool, bool)> {
        let reader = lab.db.reader().unwrap();
        lab.manifests_of(session_id, agent)
            .iter()
            .map(|m| {
                let demand = inference::get_demand(&reader, m.context_demand_id)
                    .unwrap()
                    .unwrap();
                (
                    m.selected_fragments
                        .iter()
                        .any(|f| f.reason.contains(&format!("with its IMAGE {image}"))),
                    demand.local_deployment_required,
                )
            })
            .collect()
    };
    let childs = asked(child);
    assert!(
        childs.iter().any(|&(carried, local)| carried && local),
        "its call that carried the image asked for a local route: {childs:?}"
    );
    assert!(
        childs.iter().all(|&(carried, local)| carried == local),
        "{childs:?}"
    );
    assert!(
        asked(lab.root(session_id)).iter().all(|&(_, local)| !local),
        "the parent asked for none"
    );
}
