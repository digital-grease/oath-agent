//! The write-isolated agents acceptance criteria, each proved through real sessions
//! driven by the scripted model:
//!
//! 1. an implementer's patch is verified before it is published;
//! 2. a sibling's reasoning can be hidden;
//! 3. concurrent children's results do not flood their parent's context.
//!
//! Each is read back from what the host recorded: the operations and their
//! outcomes, the change set, its verdicts and the workspace's files, the
//! fragments each model call was compiled from, and the agents' results.
//! The commands a child runs need neither a network nor a home: a script and
//! its test.

use std::sync::Arc;

use oath_core::agent::AgentInstance;
use oath_core::context::{ContextPriority, FragmentKind};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{AgentId, SeededIds, SessionId};
use oath_core::workspace::{ChangeSetStatus, Verdict};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, changeset, inference, session, task};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

const SEED: u64 = 9;

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<oath_core::time::FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(oath_core::time::FixedClock::new(
            oath_core::time::Timestamp::UNIX_EPOCH,
            1_000_000,
        ));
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

    fn workspace_path(&self, relative: &str) -> std::path::PathBuf {
        self.dir.path().join("workspace").join(relative)
    }

    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.host_reading(turns, oath_runtime::policy_files::PolicyDirectories::none())
    }

    /// A host that reads `directories`' policy files when it is built.
    fn host_reading(
        &self,
        turns: &[serde_json::Value],
        directories: oath_runtime::policy_files::PolicyDirectories,
    ) -> InProcessSessionRuntime {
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
        .with_state_dir(self.dir.path().join("state"))
        .with_policy_directories(directories);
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

    /// The text of what `agent`'s last call of `tool` reported, completed or
    /// failed.
    fn outcome(&self, session_id: SessionId, agent: AgentId, tool: &str) -> Result<String, String> {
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
                    Some(Ok(match &c.observation {
                        ContentRef::Inline { text, .. } => text.clone(),
                        ContentRef::Artifact { artifact_id, .. } => {
                            String::from_utf8(self.artifacts.get(*artifact_id).unwrap()).unwrap()
                        }
                    }))
                }
                DomainEvent::OperationFailed(f) if f.operation_id == operation => {
                    Some(Err(f.error.clone()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{tool} ended"))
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

fn join() -> serde_json::Value {
    call("agents.join", serde_json::json!({}))
}

fn shell(script: &str) -> serde_json::Value {
    call(
        "exec",
        serde_json::json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 10_000 }),
    )
}

/// The fixture an implementer writes: a script and its test, which needs
/// nothing but a shell.
fn write_greeting() -> serde_json::Value {
    call(
        "patch",
        serde_json::json!({
            "path": "greet.sh",
            "operations": [{ "op": "CREATE_FILE", "content": "echo hello\n" }]
        }),
    )
}

fn write_greeting_test() -> serde_json::Value {
    call(
        "patch",
        serde_json::json!({
            "path": "test_greet.sh",
            "operations": [{ "op": "CREATE_FILE",
                             "content": "[ \"$(sh greet.sh)\" = hello ] && echo GREETING-TEST-PASSED\n" }]
        }),
    )
}

fn run_greeting_test() -> serde_json::Value {
    shell("sh test_greet.sh")
}

/// A child's answer that delivers `value` and completes its task at `version`.
fn complete_with(
    task_id: oath_core::ids::TaskId,
    version: u64,
    value: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [
            { "kind": "STRUCTURED_OUTPUT", "value": value },
            { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
              "arguments": serde_json::json!({ "task_id": task_id.to_string(),
                                               "expected_task_state_version": version,
                                               "status": "COMPLETED" }).to_string() }
        ]
    })
}

/// What a verifier delivers: its verdict on the test it ran.
fn verdict(task_id: oath_core::ids::TaskId, verdict: &str) -> serde_json::Value {
    complete_with(
        task_id,
        2,
        serde_json::json!({
            "summary": format!("the change set {verdict}ES"),
            "findings": [], "unresolved": [],
            "details": { "verdict": verdict, "checks": [
                { "subject": "sh test_greet.sh", "outcome": "PASSED",
                  "detail": "it printed GREETING-TEST-PASSED" } ] } }),
    )
}

fn publish(changeset: oath_core::ids::ChangeSetId) -> serde_json::Value {
    call(
        "changeset.publish",
        serde_json::json!({ "changeset_id": changeset.to_string() }),
    )
}

/// The identities a script names, learned by running it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Named {
    implementer: oath_core::ids::TaskId,
    changeset: oath_core::ids::ChangeSetId,
    result: oath_core::ids::AgentResultId,
    verifier: oath_core::ids::TaskId,
}

impl Named {
    fn placeholders() -> Self {
        Self {
            implementer: "task_00000000-0000-7000-8000-000000000000".parse().unwrap(),
            changeset: "changeset_00000000-0000-7000-8000-000000000000"
                .parse()
                .unwrap(),
            result: "result_00000000-0000-7000-8000-000000000000"
                .parse()
                .unwrap(),
            verifier: "task_00000000-0000-7000-8000-000000000001".parse().unwrap(),
        }
    }
}

fn children(lab: &Lab, session_id: SessionId) -> Vec<AgentInstance> {
    let mut children =
        agent::list_children(&lab.db.reader().unwrap(), lab.root(session_id)).unwrap();
    children.sort_by_key(|c| c.created_at);
    children
}

fn profile_of(lab: &Lab, child: &AgentInstance) -> String {
    agent::get_profile(&lab.db.reader().unwrap(), child.profile_id)
        .unwrap()
        .unwrap()
        .name
}

fn the_child(lab: &Lab, session_id: SessionId, profile: &str) -> AgentInstance {
    children(lab, session_id)
        .into_iter()
        .find(|c| profile_of(lab, c) == profile)
        .unwrap_or_else(|| panic!("a {profile}"))
}

/// Run the script `turns` builds until every identity it names is the one
/// the run produces, keeping the host, whose script a waiting session
/// resumes with.
async fn run_naming(
    turns: impl Fn(Named) -> Vec<serde_json::Value>,
) -> (Lab, SessionId, Named, InProcessSessionRuntime) {
    let mut named = Named::placeholders();
    for _ in 0..8 {
        let lab = Lab::new();
        let host = lab.host(&turns(named));
        let session_id = host.create_session("greet").await.unwrap();
        let _ = host
            .prompt(session_id, "add a greeting", Cancellation::new())
            .await;
        let mut learned = named;
        for child in children(&lab, session_id) {
            match profile_of(&lab, &child).as_str() {
                "implementer" => {
                    learned.implementer = child.task_id;
                    if let Some(result) =
                        agent::result_for_agent(&lab.db.reader().unwrap(), child.id).unwrap()
                    {
                        learned.result = result.id;
                        if let Some(made) = result.changesets.first() {
                            learned.changeset = *made;
                        }
                    }
                }
                "verifier" => learned.verifier = child.task_id,
                _ => {}
            }
        }
        if learned == named {
            return (lab, session_id, named, host);
        }
        named = learned;
    }
    panic!("the identities never settled: {named:?}");
}

/// The implementer's part of a script: it writes the script and its test,
/// runs the test in its overlay, and completes with `summary`.
fn implementer_writes_and_tests(named: Named, summary: &str) -> Vec<serde_json::Value> {
    vec![
        write_greeting(),
        write_greeting_test(),
        run_greeting_test(),
        complete_with(
            named.implementer,
            2,
            serde_json::json!({ "summary": summary, "findings": [], "unresolved": [] }),
        ),
        answer("done"),
    ]
}

/// Where in `events` the first event `found` picks is.
fn position(events: &[EventEnvelope], found: impl Fn(&EventEnvelope) -> bool) -> usize {
    events.iter().position(found).expect("no such event")
}

// An implementer writes a script and its test in its own overlay and runs the
// test there; nothing reaches the workspace. Its change set cannot be published
// until it is verified, and the person is not asked about a publish that could
// not happen. A verifier, handed the change set, runs the same test in a copy
// of the workspace with the change set applied and passes it, which pins the
// pass to the workspace as it verified it. Asked again, the host asks the
// person, and on their answer the change set is written into the workspace.
#[tokio::test]
async fn an_implementers_patch_is_verified_before_it_is_published() {
    let (lab, session_id, named, host) = run_naming(|named| {
        let mut turns = vec![
            call(
                "agents.delegate",
                serde_json::json!({ "profile": "implementer", "objective": "add a greeting script and its test",
                                    "budget": { "max_calls": 6 } }),
            ),
            join(),
        ];
        turns.extend(implementer_writes_and_tests(named, "greet.sh prints hello; its test passes"));
        turns.extend([
            publish(named.changeset),
            call(
                "agents.delegate",
                serde_json::json!({ "profile": "verifier",
                                    "objective": "run test_greet.sh and say whether it passes",
                                    "inputs": [{ "kind": "CHANGESET", "id": named.changeset.to_string() }],
                                    "budget": { "max_calls": 3 } }),
            ),
            join(),
            run_greeting_test(),
            verdict(named.verifier, "PASS"),
            answer("checked"),
            publish(named.changeset),
            answer("published"),
        ]);
        turns
    })
    .await;
    let root = lab.root(session_id);
    let implementer = the_child(&lab, session_id, "implementer");
    let verifier = the_child(&lab, session_id, "verifier");

    // The implementer's test ran in its overlay, and passed there.
    let ran = lab
        .outcome(session_id, implementer.id, "exec")
        .expect("its test ran");
    assert!(ran.contains("GREETING-TEST-PASSED"), "{ran}");

    // The first publish, before any verdict, was refused without asking.
    let events = lab.events(session_id);
    let publishes: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r)
                if r.tool_name == "changeset.publish" && e.agent_id == Some(root) =>
            {
                Some(r.operation_id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(publishes.len(), 2);
    let refused = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationFailed(f) if f.operation_id == publishes[0] => {
                Some(f.error.clone())
            }
            _ => None,
        })
        .expect("the first publish was refused");
    assert!(refused.contains("verify it first"), "{refused}");
    let reader = lab.db.reader().unwrap();
    let root_task = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    let asked = oath_store::repository::approval::list_for_task(&reader, root_task).unwrap();
    assert_eq!(
        asked.len(),
        1,
        "asked once, about the verified publish only"
    );
    let refused_at = position(
        &events,
        |e| matches!(&e.payload, DomainEvent::OperationFailed(f) if f.operation_id == publishes[0]),
    );
    let verified_at = position(&events, |e| {
        matches!(e.payload, DomainEvent::ChangeSetVerified(_))
    });
    assert!(refused_at < verified_at);

    // The verifier ran the same test with the change set applied, and its
    // pass reviewed the change set, pinned to what it verified.
    let checked = lab
        .outcome(session_id, verifier.id, "exec")
        .expect("it ran the test");
    assert!(checked.contains("GREETING-TEST-PASSED"), "{checked}");
    let made = changeset::get(&reader, named.changeset).unwrap().unwrap();
    assert_eq!(made.status, ChangeSetStatus::Reviewed);
    assert!(made.reviewed_revision.is_some(), "pinned");
    let verdicts = changeset::verifications(&reader, named.changeset).unwrap();
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].verdict, Verdict::Pass);
    assert_eq!(verdicts[0].verifier_agent_id, verifier.id);
    drop(reader);

    // Nothing has reached the workspace until the person answers.
    assert!(!lab.workspace_path("greet.sh").exists());
    assert!(!lab.workspace_path("test_greet.sh").exists());
    oath_execution::ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
    .resolve(
        asked[0].id,
        oath_core::capability::ApprovalResolution::AllowedOnce,
        oath_core::principal::LOCAL_USER,
    )
    .unwrap();
    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.assistant_message.as_deref(), Some("published"));
    assert_eq!(
        std::fs::read_to_string(lab.workspace_path("greet.sh")).unwrap(),
        "echo hello\n"
    );
    assert!(lab.workspace_path("test_greet.sh").exists());
    assert_eq!(
        changeset::get(&lab.db.reader().unwrap(), named.changeset)
            .unwrap()
            .unwrap()
            .status,
        ChangeSetStatus::Published
    );
}

/// The `source_ref`s of every fragment `child` was shown.
fn shown_to(lab: &Lab, session_id: SessionId, child: AgentId) -> Vec<String> {
    let reader = lab.db.reader().unwrap();
    session::list_turns(&reader, session_id)
        .unwrap()
        .into_iter()
        .filter(|turn| turn.agent_id == Some(child))
        .flat_map(|turn| inference::list_manifests_for_turn(&reader, turn.id).unwrap())
        .flat_map(|manifest| manifest.selected_fragments)
        .map(|fragment| fragment.source_ref)
        .collect()
}

// A sibling handed an implementer's result at `HIDDEN` is shown what the
// implementer's commands printed and the change set it made, and never what it
// concluded; at `SUMMARY` it is shown the conclusion. A verifier is given
// `HIDDEN` and nothing else: asking for more refuses the delegation.
#[tokio::test]
async fn a_siblings_reasoning_can_be_hidden() {
    let hand_on = |named: Named, reasoning: &str| {
        call(
            "agents.delegate",
            serde_json::json!({ "profile": "explorer", "objective": "review what the implementer did",
                                "inputs": [{ "kind": "RESULT", "id": named.result.to_string() }],
                                "sibling_reasoning": reasoning,
                                "budget": { "max_calls": 2 } }),
        )
    };
    let (lab, session_id, named, _) = run_naming(|named| {
        let mut turns = vec![
            call(
                "agents.delegate",
                serde_json::json!({ "profile": "implementer", "objective": "add a greeting script and its test",
                                    "budget": { "max_calls": 6 } }),
            ),
            join(),
        ];
        turns.extend(implementer_writes_and_tests(
            named,
            "I concluded the greeting should be hello",
        ));
        turns.extend([
            hand_on(named, "HIDDEN"),
            join(),
            answer("seen"),
            hand_on(named, "SUMMARY"),
            join(),
            answer("seen"),
            call(
                "agents.delegate",
                serde_json::json!({ "profile": "verifier", "objective": "check it",
                                    "inputs": [{ "kind": "CHANGESET", "id": named.changeset.to_string() },
                                               { "kind": "RESULT", "id": named.result.to_string() }],
                                    "sibling_reasoning": "FULL",
                                    "budget": { "max_calls": 2 } }),
            ),
            answer("handed on"),
        ]);
        turns
    })
    .await;
    let explorers: Vec<AgentInstance> = children(&lab, session_id)
        .into_iter()
        .filter(|c| profile_of(&lab, c) == "explorer")
        .collect();
    assert_eq!(explorers.len(), 2);
    let result = named.result.to_string();
    let conclusion = format!("handed:{result}:result");

    let hidden = shown_to(&lab, session_id, explorers[0].id);
    assert!(
        hidden
            .iter()
            .any(|s| s.starts_with(&format!("handed:{result}:operation_"))),
        "what its commands printed: {hidden:?}"
    );
    assert!(
        hidden.contains(&format!("handed:{}", named.changeset)),
        "the change set it made: {hidden:?}"
    );
    assert!(
        !hidden.contains(&conclusion),
        "never what it concluded: {hidden:?}"
    );

    let summary = shown_to(&lab, session_id, explorers[1].id);
    assert!(
        summary.contains(&conclusion),
        "SUMMARY shows it: {summary:?}"
    );

    // A verifier asked to see more is refused, and none is admitted.
    assert!(
        children(&lab, session_id)
            .iter()
            .all(|c| profile_of(&lab, c) != "verifier"),
        "no verifier is given more than HIDDEN"
    );
    let refused = lab
        .outcome(session_id, lab.root(session_id), "agents.delegate")
        .expect_err("the verifier's delegation is refused");
    assert!(refused.contains("HIDDEN"), "{refused}");
    let contract = task::get(&lab.db.reader().unwrap(), explorers[0].task_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        contract.context_spec.sibling_reasoning,
        oath_core::task::SiblingReasoning::Hidden
    );
}

// Three children run at once, each concluding at length. Their parent's join
// shows each as one line, with no child's conclusion whole, and the parent's
// later turn carries each child's result as its own small fragment at the
// earlier-turn standing, never all of them whole.
#[tokio::test]
async fn concurrent_childrens_results_do_not_flood_their_parent() {
    // Every child is answered the same, whichever asks: it delivers a long
    // conclusion and finishes.
    let long = format!(
        "{} END-OF-CONCLUSION",
        "the build passed and the code is sound. ".repeat(100)
    );
    let mut turns = Vec::new();
    for _ in 0..3 {
        turns.push(call(
            "agents.delegate",
            serde_json::json!({ "profile": "explorer", "objective": "review the code",
                                "budget": { "max_calls": 2 } }),
        ));
    }
    turns.push(join());
    for _ in 0..3 {
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "STRUCTURED_OUTPUT", "value": {
                "summary": long, "findings": [], "unresolved": [] } }]
        }));
    }
    turns.extend([
        answer("all three reviewed"),
        answer("they agree the code is sound"),
    ]);
    let lab = Lab::new();
    let host = lab.host(&turns);
    let session_id = host.create_session("review").await.unwrap();
    host.prompt(session_id, "review it three times", Cancellation::new())
        .await
        .unwrap();
    let explorers = children(&lab, session_id);
    assert_eq!(explorers.len(), 3);
    let events = lab.events(session_id);
    let first_end = position(&events, |e| matches!(e.payload, DomainEvent::AgentEnded(_)));
    let started_before = events[..first_end]
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::AgentStarted(_)))
        .count();
    assert_eq!(started_before, 3, "they ran at once");
    for child in &explorers {
        let result = agent::result_for_agent(&lab.db.reader().unwrap(), child.id)
            .unwrap()
            .unwrap();
        assert!(
            result.summary.contains("END-OF-CONCLUSION"),
            "each concluded at length"
        );
    }

    // The join: one line per child, and no conclusion whole.
    let root = lab.root(session_id);
    let joined = lab
        .outcome(session_id, root, "agents.join")
        .expect("it joined");
    let lines: Vec<&str> = joined
        .lines()
        .filter(|l| l.starts_with("child agent "))
        .collect();
    assert_eq!(lines.len(), 3, "{joined}");
    assert!(lines.iter().all(|l| l.contains("whole result: artifact ")));
    assert!(!joined.contains("END-OF-CONCLUSION"), "{joined}");
    // Built to fit, never cut: each line is a child's status, the opening
    // of its conclusion and where the rest is.
    assert!(!joined.contains("truncated"), "{joined}");
    for line in &lines {
        assert!(line.len() <= 400, "one short line per child: {line}");
    }

    // A later turn carries each result apart, small, at P4.
    host.prompt(session_id, "what did they find?", Cancellation::new())
        .await
        .unwrap();
    let reader = lab.db.reader().unwrap();
    let last = lab
        .events(session_id)
        .iter()
        .rev()
        .find_map(|e| match &e.payload {
            DomainEvent::ContextCompiled(c) if e.agent_id == Some(root) => {
                Some(c.context_manifest_id)
            }
            _ => None,
        })
        .unwrap();
    let manifest = inference::get_manifest(&reader, last).unwrap().unwrap();
    let carried: Vec<_> = manifest
        .selected_fragments
        .iter()
        .filter(|f| f.kind == FragmentKind::AgentResult)
        .collect();
    for child in &explorers {
        let one = carried
            .iter()
            .find(|f| f.source_ref.ends_with(&format!("child {}", child.id)))
            .unwrap_or_else(|| panic!("{} is carried: {carried:?}", child.id));
        assert_eq!(one.priority, Some(ContextPriority::RecentTail));
    }
    // Each is carried apart and small: a child's line, never the join
    // whole and never a conclusion whole.
    for fragment in &carried {
        if fragment.source_ref.contains(" child ") {
            assert!(
                fragment.token_cost <= 128,
                "{} costs {} tokens",
                fragment.source_ref,
                fragment.token_cost
            );
        }
    }
}
