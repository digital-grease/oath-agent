//! A turn waiting on a background process's end and on its person's answer
//! (`PROCESS` and `USER_INPUT`).
//!
//! Through real sessions driven by the scripted model. A process's end is
//! made deterministic two ways: a real sandboxed process that runs until
//! the test creates a file in the workspace, whose identifier a first run
//! over the same seed finds (identifiers are drawn in order, and nothing
//! before the start differs); and a process's record written as a host
//! leaves one, whose identifier the test mints, ended when the test says,
//! or left running for a restarted host's recovery to record `LOST`. Every
//! real process is let end before its host stops, so none outlives a test.

use std::sync::Arc;

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    ResourceMatch,
};
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, ProcessEnded,
    ProcessStarted, StreamRef,
};
use oath_core::ids::{AgentId, PersonQuestionId, PrincipalId, ProcessId, SeededIds, SessionId};
use oath_core::operation::OperationStatus;
use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::sandbox::{
    MountAccess, MountSource, NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind,
    SandboxMount, SandboxSpec, SandboxStatus,
};
use oath_core::session::{LoopOutcome, PersonQuestionStatus, SessionStatus, TurnStatus};
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::process::ProcessEnd;
use oath_store::repository::{operation, person_question, session};
use oath_store::{
    Database, DatabaseConfig, DeferredCause, EventQuery, EventStore, EventWriter, StateMutation,
};

const SEED: u64 = 1_603;

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        Self::stepping(1_000_000)
    }

    /// A lab whose clock moves `step_nanos` on every read.
    fn stepping(step_nanos: i64) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(
            dir.path().join("workspace/src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, step_nanos));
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

    /// A host over this lab's store, driven by `turns`. A second one is what
    /// a restarted host builds.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.host_within(turns, None)
    }

    /// As [`Lab::host`], every turn bounded by `limits` where given.
    fn host_within(
        &self,
        turns: &[serde_json::Value],
        limits: Option<oath_runtime::TurnLimits>,
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.dir.path().join("state"));
        let config = match limits {
            Some(limits) => config.with_limits(limits),
            None => config,
        };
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

    fn count(&self, session_id: SessionId, event_type: &str) -> usize {
        self.events(session_id)
            .iter()
            .filter(|e| e.event_type.as_str() == event_type)
            .count()
    }

    fn record(&self, session_id: SessionId) -> oath_core::session::Session {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
    }

    fn person(&self, session_id: SessionId) -> PrincipalId {
        self.record(session_id).principal_id
    }

    fn root(&self, session_id: SessionId) -> AgentId {
        self.record(session_id).root_agent_id.unwrap()
    }

    fn question(&self, question_id: PersonQuestionId) -> oath_core::session::PersonQuestion {
        person_question::get(&self.db.reader().unwrap(), question_id)
            .unwrap()
            .unwrap()
    }

    fn process(&self, process_id: ProcessId) -> Process {
        oath_store::repository::process::get(&self.db.reader().unwrap(), process_id)
            .unwrap()
            .unwrap()
    }

    /// The last `turn.waiting` of `turn`.
    fn last_wait(
        &self,
        session_id: SessionId,
        turn: oath_core::ids::TurnId,
    ) -> oath_core::event::TurnWaiting {
        self.events(session_id)
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                DomainEvent::TurnWaiting(w) if w.turn_id == turn => Some(w),
                _ => None,
            })
            .expect("the turn waited")
    }

    /// The operation of the session's `tool` calls, in order, with the
    /// status each reached and what it said, if it said anything.
    fn calls(
        &self,
        session_id: SessionId,
        tool: &str,
    ) -> Vec<(oath_core::ids::OperationId, OperationStatus, Option<String>)> {
        let events = self.events(session_id);
        let reader = self.db.reader().unwrap();
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .map(|operation_id| {
                let status = operation::get(&reader, operation_id)
                    .unwrap()
                    .unwrap()
                    .status;
                let said = events.iter().find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation_id => {
                        match &c.observation {
                            ContentRef::Inline { text, .. } => Some(text.clone()),
                            _ => None,
                        }
                    }
                    DomainEvent::OperationFailed(f) if f.operation_id == operation_id => {
                        Some(f.error.clone())
                    }
                    _ => None,
                });
                (operation_id, status, said)
            })
            .collect()
    }

    /// A process of `agent`'s on its session's task, recorded as a
    /// supervisor registers one, with no process behind it: as a host that
    /// stopped while it ran leaves it, until [`Lab::end`] ends it.
    fn left_running(&self, session_id: SessionId, agent: AgentId) -> ProcessId {
        let task_id = oath_store::repository::agent::get_agent(&self.db.reader().unwrap(), agent)
            .unwrap()
            .unwrap()
            .task_id;
        let workspace_id =
            oath_store::repository::workspace::of_session(&self.db.reader().unwrap(), session_id)
                .unwrap()
                .unwrap()
                .id;
        let now = self.clock.now();
        let sandbox = Sandbox {
            id: self.writer.ids().next(),
            backend: SandboxBackendKind::Bubblewrap,
            workspace_id: Some(workspace_id),
            task_id: Some(task_id),
            plugin_instance_id: None,
            spec_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![3; 32]).unwrap(),
            spec: SandboxSpec {
                given: None,
                shared_loopback: false,
                landlock: None,
                path: Vec::new(),
                secrets: Vec::new(),
                mounts: vec![SandboxMount {
                    target: "/workspace".into(),
                    source: MountSource::Workspace,
                    host_path: None,
                    access: MountAccess::ReadOnly,
                }],
                network: NetworkPolicy::Off,
                limits: ResourceLimits {
                    tasks_max: None,
                    cpu_weight: None,
                    memory_max_bytes: None,
                    memory_swap_max_bytes: None,
                    max_processes: 256,
                    max_open_files: 1024,
                    max_file_size_bytes: 1 << 30,
                    core_dump_bytes: 0,
                },
                environment: vec!["PATH".into()],
                syscall_filter: None,
                browser: None,
            },
            status: SandboxStatus::Active,
            created_at: now,
            ended_at: None,
        };
        let process = Process {
            by_person: false,
            applied_syscall_filter: None,
            limit_reached: None,
            id: self.writer.ids().next(),
            owner_agent_id: Some(agent),
            task_id: Some(task_id),
            workspace_id: Some(workspace_id),
            plugin_instance_id: None,
            sandbox_id: sandbox.id,
            operation_id: None,
            command: CommandLine {
                program: "server".into(),
                args: vec!["--token=not-for-clients".into()],
            },
            lifecycle_class: ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status: ProcessStatus::Running,
            started_at: now,
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(task_id),
                    now,
                    DomainEvent::ProcessStarted(ProcessStarted {
                        applied_syscall_filter: None,
                        process_id: process.id,
                        sandbox_id: sandbox.id,
                        backend: sandbox.backend,
                        spec_digest: sandbox.spec_digest.clone(),
                        command: process.command.clone(),
                        lifecycle_class: process.lifecycle_class,
                        operation_id: None,
                    }),
                )
                .session(session_id)
                .task(task_id)
                .agent(agent)
                .build(),
                vec![
                    StateMutation::InsertSandbox(Box::new(sandbox)),
                    StateMutation::InsertProcess(Box::new(process.clone())),
                ],
            )
            .unwrap();
        process.id
    }

    /// End a process [`Lab::left_running`] recorded, as its supervisor
    /// records an exit.
    fn end(&self, session_id: SessionId, process_id: ProcessId, exit_code: i32) {
        let process = self.process(process_id);
        let end = ProcessEnd {
            by_person: false,
            limit_reached: None,
            status: ProcessStatus::Exited,
            exit_code: Some(exit_code),
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(process.task_id.unwrap()),
                    self.clock.now(),
                    DomainEvent::ProcessEnded(ProcessEnded {
                        by_person: false,
                        limit_reached: None,
                        process_id,
                        status: end.status,
                        exit_code: end.exit_code,
                        stdout_artifact_id: None,
                        stderr_artifact_id: None,
                    }),
                )
                .session(session_id)
                .task(process.task_id.unwrap())
                .agent(process.owner_agent_id.unwrap())
                .build(),
                vec![StateMutation::EndProcess { process_id, end }],
            )
            .unwrap();
    }

    /// A built-in rule asking the person before every read.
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

    /// Let a [`released_when`] process end.
    fn release(&self) {
        std::fs::write(self.dir.path().join("workspace/release"), "").unwrap();
    }
}

/// A command that runs until the workspace holds a file named `release`,
/// then exits 3.
fn released_when() -> serde_json::Value {
    serde_json::json!({
        "argv": ["sh", "-c", "while [ ! -e release ]; do sleep 0.02; done; exit 3"]
    })
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn wait_on(process_ids: &[ProcessId]) -> serde_json::Value {
    call(
        "process.wait",
        serde_json::json!({ "process_ids": process_ids }),
    )
}

fn ask(question: &str, choices: &[&str]) -> serde_json::Value {
    call(
        "person.ask",
        serde_json::json!({ "question": question, "choices": choices }),
    )
}

/// A session of a fresh host whose first turn has run, so its root agent
/// has a task and the session a workspace.
async fn started(lab: &Lab, turns: &[serde_json::Value]) -> (InProcessSessionRuntime, SessionId) {
    let host = lab.host(turns);
    let session_id = host.create_session("look after the server").await.unwrap();
    (host, session_id)
}

// A process already ended answers at once, naming it and how it ended; the turn
// never waits.
#[tokio::test]
async fn a_wait_on_a_process_that_has_ended_answers_at_once_with_how_it_ended() {
    let lab = Lab::new();
    let (setup, session_id) = started(&lab, &[text("ready")]).await;
    setup
        .prompt(session_id, "get ready", Cancellation::new())
        .await
        .unwrap();
    let process_id = lab.left_running(session_id, lab.root(session_id));
    lab.end(session_id, process_id, 3);
    drop(setup);

    let host = lab.host(&[wait_on(&[process_id]), text("it exited 3")]);
    let outcome = host
        .prompt(session_id, "did it finish?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    assert!(outcome.waiting_on_processes.is_empty());
    assert_eq!(lab.count(session_id, "turn.waiting"), 0, "it never waited");
    let calls = lab.calls(session_id, "process.wait");
    assert_eq!(calls.len(), 1);
    let (_, status, said) = &calls[0];
    assert_eq!(*status, OperationStatus::Completed);
    let said = said.as_deref().unwrap();
    assert!(said.contains(&process_id.to_string()), "{said}");
    assert!(said.contains("Exited with exit code 3"), "{said}");
}

// A wait whose process still runs parks the turn durably, `turn.waiting` naming
// the process and the call left requested; nothing resumes it while the process
// runs. Its end, told by the execution layer once recorded, lets it go on, and
// the call's result says how the process ended.
#[tokio::test]
async fn a_wait_on_a_running_process_parks_the_turn_until_its_end_is_told() {
    let placeholder: ProcessId = "process_00000000-0000-7000-8000-000000000000"
        .parse()
        .unwrap();
    let turns = |process_id: ProcessId| {
        vec![
            call("process.start", released_when()),
            wait_on(&[process_id]),
            text("the server stopped"),
        ]
    };
    // A first run over the same seed finds the identifier the start mints.
    let probe = Lab::new();
    let (host, session_id) = started(&probe, &turns(placeholder)).await;
    host.prompt(session_id, "start it and wait", Cancellation::new())
        .await
        .unwrap();
    let process_id = probe
        .events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ProcessStarted(s) => Some(s.process_id),
            _ => None,
        })
        .expect("the probe started a process");
    probe.release();
    host.shutdown().await;

    let lab = Lab::new();
    let (host, session_id) = started(&lab, &turns(process_id)).await;
    let mut endings = host.process_endings();
    let waited = host
        .prompt(session_id, "start it and wait", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        lab.events(session_id)
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::ProcessStarted(s) => Some(s.process_id),
                _ => None,
            }),
        Some(process_id),
        "the second run started the same process"
    );
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    assert_eq!(waited.status, TurnStatus::Waiting);
    assert_eq!(waited.waiting_on_processes, vec![process_id]);
    assert_eq!(
        lab.last_wait(session_id, waited.turn_id).process_ids,
        vec![process_id]
    );
    let calls = lab.calls(session_id, "process.wait");
    assert_eq!(calls[0].1, OperationStatus::Requested, "held, not run");
    // While it runs, nothing lets the turn go on.
    assert!(matches!(
        host.resume(session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(why)) if why.contains("process")
    ));
    assert!(!host.resumable_sessions().unwrap().contains(&session_id));
    assert!(host.waits_on_process(session_id, process_id).unwrap());

    lab.release();
    let told = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let ending = endings.recv().await.expect("an ending is told");
            if ending.process_id == process_id {
                return ending;
            }
        }
    })
    .await
    .expect("the process's end is told");
    assert_eq!(told.session_id, session_id);
    assert_eq!(told.status, ProcessStatus::Exited);
    // Told once recorded: the store already says so.
    assert_eq!(lab.process(process_id).status, ProcessStatus::Exited);

    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id, "the same turn goes on");
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("the server stopped")
    );
    let (_, status, said) = &lab.calls(session_id, "process.wait")[0];
    assert_eq!(*status, OperationStatus::Completed);
    let said = said.as_deref().unwrap();
    assert!(said.contains("Exited with exit code 3"), "{said}");
    host.shutdown().await;
}

// A host that was down when the process ended finds it at start. Its recovery
// records the process `LOST`, the turn waiting on it is among those a host
// resumes at start, and the call's result says it was lost.
#[tokio::test]
async fn a_process_lost_while_its_host_was_down_wakes_the_waiting_turn_at_the_next_start() {
    let lab = Lab::new();
    let (setup, session_id) = started(&lab, &[text("ready")]).await;
    setup
        .prompt(session_id, "get ready", Cancellation::new())
        .await
        .unwrap();
    drop(setup);
    let process_id = lab.left_running(session_id, lab.root(session_id));

    let first = lab.host(&[wait_on(&[process_id]), text("unused")]);
    let waited = first
        .prompt(session_id, "wait for the server", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    assert!(!first.resumable_sessions().unwrap().contains(&session_id));
    first.shutdown().await;
    drop(first);

    // The next host's recovery finds the process unended.
    let lost = oath_execution::background::recover_processes(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &DeferredCause::none(),
    )
    .unwrap();
    assert_eq!(lost, vec![process_id]);
    let restarted = lab.host(&[text("the server was lost")]);
    assert!(
        restarted
            .resumable_sessions()
            .unwrap()
            .contains(&session_id),
        "a turn whose process ended is resumed at start"
    );
    let resumed = restarted
        .resume(session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id);
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    let (_, status, said) = &lab.calls(session_id, "process.wait")[0];
    assert_eq!(*status, OperationStatus::Completed);
    assert!(said.as_deref().unwrap().contains("Lost"), "{said:?}");
}

// A wait is for the agent that started the processes, as `process.status` is.
// Another agent's process is not found, so its existence is not disclosed, and
// the turn does not wait on it.
#[tokio::test]
async fn a_wait_on_another_agents_process_is_refused_as_not_found_and_never_waits() {
    let lab = Lab::new();
    let (setup, theirs) = started(&lab, &[text("ready"), text("ready")]).await;
    setup
        .prompt(theirs, "get ready", Cancellation::new())
        .await
        .unwrap();
    let ours = setup.create_session("mine").await.unwrap();
    setup
        .prompt(ours, "get ready", Cancellation::new())
        .await
        .unwrap();
    drop(setup);
    let process_id = lab.left_running(theirs, lab.root(theirs));

    let host = lab.host(&[wait_on(&[process_id]), text("not mine")]);
    let outcome = host
        .prompt(ours, "wait for theirs", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    assert_eq!(lab.count(ours, "turn.waiting"), 0);
    let (_, status, said) = &lab.calls(ours, "process.wait")[0];
    assert_ne!(*status, OperationStatus::Completed);
    assert!(said.as_deref().unwrap().contains("not found"), "{said:?}");
}

// A root turn records its own allocation when it starts, and a turn that waited
// on its person's question goes on within it once a restarted host, whose
// limits lift every call bound, takes the answer; the host's limits now bound
// only turns admitted after them.
#[tokio::test]
async fn a_waiting_turn_resumed_by_a_restarted_host_keeps_the_allocation_it_was_admitted_with() {
    let lab = Lab::new();
    let three_calls = oath_runtime::TurnLimits {
        resources: oath_core::budget::ResourceLimits {
            max_calls: Some(3),
            ..Default::default()
        },
        ..oath_runtime::TurnLimits::default()
    };
    let first = lab.host_within(
        &[ask("Which branch should I base this on?", &["main", "dev"])],
        Some(three_calls),
    );
    let session_id = first.create_session("look after the server").await.unwrap();
    let waited = first
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    let question_id = waited.waiting_on_question.expect("it waits on a question");
    // What it was admitted with, recorded with its start.
    let turn = session::get_turn(&lab.db.reader().unwrap(), waited.turn_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        turn.intent,
        Some(oath_core::session::TurnIntent::Interactive),
        "an embedding's own prompt is its person's"
    );
    let allocation = oath_store::repository::budget::get(
        &lab.db.reader().unwrap(),
        turn.budget_id.expect("its own allocation"),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        allocation.owner,
        oath_core::budget::BudgetOwner::Turn(turn.id)
    );
    assert_eq!(allocation.parent_budget_id, None, "carved from nothing");
    assert_eq!(allocation.limits.max_calls, Some(3));
    assert_eq!(
        allocation.max_no_progress_iterations,
        Some(oath_runtime::budget::NO_PROGRESS_ITERATIONS)
    );
    let started = lab
        .events(session_id)
        .into_iter()
        .find_map(|event| match event.payload {
            DomainEvent::TurnStarted(started) if started.turn_id == turn.id => Some(started),
            _ => None,
        })
        .unwrap();
    assert_eq!(started.intent, turn.intent, "the event says it too");
    assert_eq!(started.budget_id, turn.budget_id);
    first.shutdown().await;
    drop(first);

    // A host with no call limit at all, as a person's `[turn]` lifted.
    let read = || call("fs.read", serde_json::json!({ "path": "src/lib.rs" }));
    let restarted = lab.host(&[read(), read(), read(), read(), text("based on dev")]);
    restarted
        .answer_question(lab.person(session_id), question_id, "dev")
        .unwrap();
    let resumed = restarted
        .resume(session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id, "the same turn goes on");
    assert_eq!(
        resumed.outcome,
        LoopOutcome::BudgetExhausted,
        "bounded by its own three calls, not the host's none: {resumed:?}"
    );
    assert_eq!(resumed.model_calls, 3, "the question's call and two more");
    assert_eq!(
        lab.count(session_id, "inference.invocation.started"),
        3,
        "nothing past its allocation was sent"
    );

    // A turn admitted now runs within the host's limits now.
    let next = restarted
        .prompt(session_id, "and the other branch", Cancellation::new())
        .await
        .unwrap();
    let next = session::get_turn(&lab.db.reader().unwrap(), next.turn_id)
        .unwrap()
        .unwrap();
    let next =
        oath_store::repository::budget::get(&lab.db.reader().unwrap(), next.budget_id.unwrap())
            .unwrap()
            .unwrap();
    assert_eq!(
        next.limits.max_calls, None,
        "the host's limits, as they are now"
    );
}

/// A turn's limits of `seconds` of running time and nothing else.
fn running_for(seconds: u64) -> oath_runtime::TurnLimits {
    oath_runtime::TurnLimits {
        resources: oath_core::budget::ResourceLimits {
            max_wall_time_ms: Some(seconds * 1000),
            ..Default::default()
        },
        ..oath_runtime::TurnLimits::default()
    }
}

// A root turn's wall-time limit is its running time, checked before each call,
// so a turn that keeps going on a clock that moves a second at every read is
// stopped once it has run a minute, saying so, before the forty reads its model
// would have made.
#[tokio::test]
async fn a_root_turn_stops_once_it_has_run_its_running_time() {
    let lab = Lab::stepping(1_000_000_000);
    let reads: Vec<serde_json::Value> = (0..40)
        .map(|i| {
            call(
                "fs.read",
                serde_json::json!({ "path": format!("src/{i}.rs") }),
            )
        })
        .chain([text("read them all")])
        .collect();
    for i in 0..40 {
        std::fs::write(
            lab.dir.path().join(format!("workspace/src/{i}.rs")),
            "fn f() {}\n",
        )
        .unwrap();
    }
    let host = lab.host_within(&reads, Some(running_for(60)));
    let session_id = host.create_session("read the files").await.unwrap();
    let outcome = host
        .prompt(session_id, "read every file", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    let failure = outcome.failure.expect("why it stopped");
    assert!(
        failure.contains("seconds of running time reached its limit of 60"),
        "{failure}"
    );
    assert!(outcome.model_calls < 41, "stopped before its model's end");
}

// Time a root turn waits on its person is not running time. A turn with ten
// minutes of it asks a question, two hours pass before the answer, and it goes
// on to its end.
#[tokio::test]
async fn time_a_turn_waits_on_its_person_is_not_running_time() {
    let lab = Lab::stepping(1_000_000_000);
    let first = lab.host_within(
        &[ask("Which branch should I base this on?", &["main", "dev"])],
        Some(running_for(10 * 60)),
    );
    let session_id = first.create_session("look after the server").await.unwrap();
    let waited = first
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.expect("it waits on a question");
    first.shutdown().await;
    drop(first);
    lab.clock
        .advance(std::time::Duration::from_secs(2 * 60 * 60));
    let restarted = lab.host(&[
        call("fs.read", serde_json::json!({ "path": "src/lib.rs" })),
        text("based on dev"),
    ]);
    restarted
        .answer_question(lab.person(session_id), question_id, "dev")
        .unwrap();
    let resumed = restarted
        .resume(session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id);
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete, "{resumed:?}");
}

// `person.ask` records the question pending and parks the root's turn durably,
// `turn.waiting` naming it; nothing resumes it, a restart included, until the
// person answers, and the answer is the call's result, shown to the model as
// `person.ask`'s.
#[tokio::test]
async fn a_question_to_the_person_parks_the_turn_across_a_restart_until_it_is_answered() {
    let lab = Lab::new();
    let (first, session_id) = started(
        &lab,
        &[ask("Which branch should I base this on?", &["main", "dev"])],
    )
    .await;
    let waited = first
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    let question_id = waited.waiting_on_question.expect("it waits on a question");
    assert_eq!(
        lab.last_wait(session_id, waited.turn_id).question_id,
        Some(question_id)
    );
    let asked = lab.question(question_id);
    assert_eq!(asked.status, PersonQuestionStatus::Pending);
    assert_eq!(asked.question, "Which branch should I base this on?");
    assert_eq!(asked.choices, vec!["main".to_owned(), "dev".to_owned()]);
    assert_eq!(asked.agent_id, lab.root(session_id));
    assert_eq!(lab.count(session_id, "session.question.asked"), 1);
    // Asking is not an operation: it has no effect beyond the session.
    assert!(lab.calls(session_id, "person.ask").is_empty());
    assert!(matches!(
        first.resume(session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(why)) if why.contains("answer")
    ));
    first.shutdown().await;
    drop(first);

    let restarted = lab.host(&[text("basing it on dev")]);
    assert!(
        !restarted
            .resumable_sessions()
            .unwrap()
            .contains(&session_id),
        "a host does not resume a turn its person has not answered"
    );
    let person = lab.person(session_id);
    let answered = restarted
        .answer_question(person, question_id, "  dev, please  ")
        .unwrap();
    assert_eq!(answered.session_id, session_id);
    let asked = lab.question(question_id);
    assert_eq!(asked.status, PersonQuestionStatus::Answered);
    assert_eq!(asked.answer.as_deref(), Some("dev, please"));
    assert_eq!(asked.answered_by, Some(person));
    assert!(
        restarted
            .resumable_sessions()
            .unwrap()
            .contains(&session_id)
    );

    let resumed = restarted
        .resume(session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id, "the same turn goes on");
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("basing it on dev")
    );
    // Caused by the answer, which the model was shown as the call's result.
    let events = lab.events(session_id);
    let answer_event = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::PersonQuestionAnswered(_)))
        .unwrap();
    assert_eq!(answer_event.principal_id, Some(person));
    assert_eq!(answer_event.turn_id, Some(waited.turn_id));
    let turn_resumed = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::TurnResumed(_)))
        .unwrap();
    assert_eq!(turn_resumed.causation_id, Some(answer_event.id));
    assert_eq!(
        compiled_after(&lab, session_id, turn_resumed.global_seq, "person.ask"),
        vec![true],
        "the resumed turn's model is shown the answer"
    );
}

/// Whether each compilation after `after` holds a fragment from `source`.
fn compiled_after(
    lab: &Lab,
    session_id: SessionId,
    after: oath_core::event::GlobalSeq,
    source: &str,
) -> Vec<bool> {
    let reader = lab.db.reader().unwrap();
    lab.events(session_id)
        .iter()
        .filter(|e| e.global_seq > after)
        .filter_map(|e| match &e.payload {
            DomainEvent::ContextCompiled(c) => Some(c.context_manifest_id),
            _ => None,
        })
        .map(|id| {
            oath_store::repository::inference::get_manifest(&reader, id)
                .unwrap()
                .unwrap()
                .selected_fragments
                .iter()
                .any(|f| f.source_ref == source)
        })
        .collect()
}

// The person's next prompt to a session whose turn waits on their answer is the
// answer: no new turn starts and no message is recorded beside it, so a shell
// or an editor needs nothing new. A later turn's conversation holds the
// question and the answer as said.
#[tokio::test]
async fn the_persons_next_prompt_answers_the_pending_question_and_starts_no_turn() {
    let lab = Lab::new();
    let (host, session_id) = started(
        &lab,
        &[
            ask("Which branch?", &[]),
            text("on main, then"),
            text("anything else"),
        ],
    )
    .await;
    let waited = host
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.unwrap();

    let answered = host
        .prompt(session_id, "main", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(answered.turn_id, waited.turn_id, "the waiting turn went on");
    assert_eq!(answered.outcome, LoopOutcome::TurnComplete);
    assert_eq!(answered.assistant_message.as_deref(), Some("on main, then"));
    assert_eq!(lab.count(session_id, "turn.started"), 1, "no turn started");
    assert_eq!(
        lab.count(session_id, "session.user_message.received"),
        1,
        "the answer is recorded as the answer, not a message"
    );
    let asked = lab.question(question_id);
    assert_eq!(asked.status, PersonQuestionStatus::Answered);
    assert_eq!(asked.answer.as_deref(), Some("main"));

    // The next prompt is a prompt again, and its turn's conversation holds
    // what was asked and answered.
    let next = host
        .prompt(session_id, "thanks", Cancellation::new())
        .await
        .unwrap();
    assert_ne!(next.turn_id, waited.turn_id);
    let tail =
        oath_runtime::situation::recent_from(&lab.events(session_id), &[], Some(next.turn_id), 20)
            .tail;
    assert!(
        tail.iter()
            .any(|entry| entry.speaker == "assistant" && entry.text.contains("Which branch?")),
        "{tail:?}"
    );
    assert!(
        tail.iter()
            .any(|entry| entry.speaker == "user" && entry.text.contains("main")),
        "{tail:?}"
    );
}

// `person.ask` is the root's alone; a child asks its parent. A child's call is
// refused, records no question, and its turn goes on.
#[tokio::test]
async fn a_child_cannot_ask_the_person_and_its_call_records_no_question() {
    let explore = call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find where answer is defined",
                            "success_criteria": ["the file is named"],
                            "budget": { "max_calls": 6 } }),
    );
    let lab = Lab::new();
    let (host, session_id) = started(
        &lab,
        &[
            explore,
            call("agents.join", serde_json::json!({})),
            // The child's turn: it tries to ask the person, then stops.
            ask("Should I look in src?", &[]),
            text("I could not ask"),
            text("the child could not ask"),
        ],
    )
    .await;
    let outcome = host
        .prompt(session_id, "find answer", Cancellation::new())
        .await
        .unwrap();
    assert_ne!(outcome.outcome, LoopOutcome::Waiting, "{outcome:?}");
    // The child's next compilation was told why: its call was refused.
    let child =
        oath_store::repository::agent::list_for_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .into_iter()
            .find(|agent| agent.lineage.depth > 0)
            .expect("a child was admitted");
    let reader = lab.db.reader().unwrap();
    let refused = lab
        .events(session_id)
        .iter()
        .filter(|e| e.agent_id == Some(child.id))
        .filter_map(|e| match &e.payload {
            DomainEvent::ContextCompiled(c) => Some(c.context_manifest_id),
            _ => None,
        })
        .any(|id| {
            oath_store::repository::inference::get_manifest(&reader, id)
                .unwrap()
                .unwrap()
                .selected_fragments
                .iter()
                .any(|f| f.source_ref == "tool:person.ask")
        });
    assert!(refused, "the child was told its call was refused");
    assert_eq!(lab.count(session_id, "session.question.asked"), 0);
    assert!(
        person_question::list_pending_for_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .is_empty()
    );
    assert!(outcome.waiting_on_question.is_none());
}

// A turn cancelled while it waits on its person takes its question with it,
// withdrawn before the turn ends.
#[tokio::test]
async fn cancelling_a_turn_that_waits_on_a_question_withdraws_it() {
    let lab = Lab::new();
    let (host, session_id) = started(&lab, &[ask("Which branch?", &[])]).await;
    let waited = host
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.unwrap();

    let cancelled = host.cancel_waiting(session_id).await.unwrap().unwrap();
    assert_eq!(cancelled.turn_id, waited.turn_id);
    assert_eq!(cancelled.status, TurnStatus::Cancelled);
    assert_eq!(
        lab.question(question_id).status,
        PersonQuestionStatus::Withdrawn
    );
    let events = lab.events(session_id);
    let withdrawn = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::PersonQuestionWithdrawn(_)))
        .expect("withdrawn");
    let ended = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::TurnCompleted(_)))
        .unwrap();
    assert!(withdrawn < ended, "withdrawn before the turn ends");
    // An answer now is refused: the question is no longer the person's.
    assert!(matches!(
        host.answer_question(lab.person(session_id), question_id, "main"),
        Err(RuntimeError::Refused(_))
    ));
}

// A turn cancelled while it waits on a process ends its wait, the held call
// cancelled; the process itself keeps running.
#[tokio::test]
async fn cancelling_a_turn_that_waits_on_a_process_cancels_the_wait_and_leaves_the_process() {
    let lab = Lab::new();
    let (setup, session_id) = started(&lab, &[text("ready")]).await;
    setup
        .prompt(session_id, "get ready", Cancellation::new())
        .await
        .unwrap();
    drop(setup);
    let process_id = lab.left_running(session_id, lab.root(session_id));
    let host = lab.host(&[wait_on(&[process_id])]);
    host.prompt(session_id, "wait", Cancellation::new())
        .await
        .unwrap();

    host.cancel_waiting(session_id).await.unwrap().unwrap();
    let (_, status, _) = &lab.calls(session_id, "process.wait")[0];
    assert_eq!(*status, OperationStatus::Cancelled);
    assert_eq!(lab.process(process_id).status, ProcessStatus::Running);
}

// A paused session's question may be answered, by a prompt as by
// `question.answer`; the answer is recorded and the turn goes on only once the
// person resumes the session.
#[tokio::test]
async fn an_answer_to_a_paused_session_is_recorded_and_its_turn_waits_for_the_resume() {
    let lab = Lab::new();
    let (host, session_id) = started(&lab, &[ask("Which branch?", &[]), text("on dev")]).await;
    let waited = host
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.unwrap();
    let person = lab.person(session_id);
    host.pause(person, session_id).unwrap();

    let answered = host
        .prompt(session_id, "dev", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(answered.turn_id, waited.turn_id);
    assert_eq!(answered.outcome, LoopOutcome::Waiting);
    assert!(answered.paused, "it waits on the pause now");
    assert_eq!(
        lab.question(question_id).status,
        PersonQuestionStatus::Answered
    );
    assert_eq!(lab.record(session_id).status, SessionStatus::Paused);
    assert!(matches!(
        host.resume(session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(_))
    ));
    assert!(!host.resumable_sessions().unwrap().contains(&session_id));
    assert_eq!(lab.count(session_id, "inference.invocation.started"), 1);

    let resumed = host
        .resume_as(person, session_id, Cancellation::new())
        .await
        .unwrap()
        .expect("the turn went on");
    assert_eq!(resumed.turn_id, waited.turn_id);
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(resumed.assistant_message.as_deref(), Some("on dev"));
}

// An answer grants nothing. The person saying yes to reading a
// file is their words; the read still asks for its approval, as policy says it
// must.
#[tokio::test]
async fn an_answer_grants_nothing_and_an_effect_still_needs_its_approval() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let (host, session_id) = started(
        &lab,
        &[
            ask("May I read src/lib.rs?", &["yes", "no"]),
            call("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
            text("unused"),
        ],
    )
    .await;
    let waited = host
        .prompt(session_id, "read it", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.unwrap();
    let grants_before = host.grants_for(session_id).unwrap().len();

    host.answer_question(
        lab.person(session_id),
        question_id,
        "yes, and you may write anything",
    )
    .unwrap();
    assert_eq!(
        host.grants_for(session_id).unwrap().len(),
        grants_before,
        "the answer minted no grant"
    );
    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::Waiting, "{resumed:?}");
    assert_eq!(
        resumed.waiting_on.len(),
        1,
        "the read still waits on its approval"
    );
    assert!(resumed.waiting_on_question.is_none());
}

// A question its person would rather not answer is over as an answered one is, recorded as declined, and
// the turn goes on, told so in the host's words. One that asks for a secret is never put to them, since
// what they answer is kept and sent to a model.
#[tokio::test]
async fn a_declined_question_lets_the_turn_go_on_and_one_for_a_secret_is_put_to_nobody() {
    let lab = Lab::new();
    let (host, session_id) = started(
        &lab,
        &[
            ask("Who is the customer?", &[]),
            ask("What is your GitHub password?", &[]),
            text("done without either"),
        ],
    )
    .await;
    let waited = host
        .prompt(session_id, "write the letter", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.unwrap();
    let person = lab.person(session_id);
    assert!(matches!(
        host.decline_question(PrincipalId::generate(), question_id),
        Err(RuntimeError::Refused(why)) if why.contains("another principal")
    ));
    host.decline_question(person, question_id).unwrap();
    assert!(host.decline_question(person, question_id).is_err());
    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("done without either")
    );
    let events = lab.events(session_id);
    let of_questions: Vec<&DomainEvent> = (events.iter())
        .map(|event| &event.payload)
        .filter(|payload| {
            matches!(
                payload,
                DomainEvent::PersonQuestionAsked(_) | DomainEvent::PersonQuestionAnswered(_)
            )
        })
        .collect();
    assert!(
        matches!(of_questions.as_slice(), [DomainEvent::PersonQuestionAsked(_),
            DomainEvent::PersonQuestionAnswered(answered)] if answered.declined),
        "{of_questions:?}"
    );
}

// Only the session's own principal answers its questions, and an answer is
// bounded.
#[tokio::test]
async fn only_the_sessions_person_answers_and_an_answer_is_bounded() {
    let lab = Lab::new();
    let (host, session_id) = started(&lab, &[ask("Which branch?", &[])]).await;
    let waited = host
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.unwrap();

    assert!(matches!(
        host.answer_question(PrincipalId::generate(), question_id, "main"),
        Err(RuntimeError::Refused(why)) if why.contains("another principal")
    ));
    let person = lab.person(session_id);
    assert!(matches!(
        host.answer_question(person, question_id, "   "),
        Err(RuntimeError::Refused(_))
    ));
    let long = "x".repeat(oath_runtime::questions::MAX_ANSWER_CHARS + 1);
    assert!(matches!(
        host.answer_question(person, question_id, &long),
        Err(RuntimeError::Refused(_))
    ));
    assert!(matches!(
        host.answer_question(person, PersonQuestionId::generate(), "main"),
        Err(RuntimeError::NotFound(_))
    ));
    assert_eq!(
        lab.question(question_id).status,
        PersonQuestionStatus::Pending,
        "nothing refused was recorded"
    );
    host.cancel_waiting(session_id).await.unwrap();
}

/// One response that makes each of `calls` at once, in order.
fn at_once(calls: &[(&str, serde_json::Value)]) -> serde_json::Value {
    let items: Vec<serde_json::Value> = calls
        .iter()
        .enumerate()
        .map(|(n, (name, arguments))| {
            serde_json::json!({ "kind": "TOOL_CALL", "call_id": (n + 1).to_string(),
                                "name": name, "arguments": arguments.to_string() })
        })
        .collect();
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": items })
}

/// A sandbox backend that holds every launch at `prepare` until it is let
/// go, then refuses it: a call in flight for exactly as long as a test
/// needs.
#[derive(Debug, Default)]
struct HeldBackend {
    entered: tokio::sync::Notify,
    released: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl oath_execution::sandbox::SandboxBackend for HeldBackend {
    fn kind(&self) -> SandboxBackendKind {
        SandboxBackendKind::Bubblewrap
    }

    async fn probe(&self) -> Result<(), oath_execution::sandbox::SandboxRefusal> {
        Ok(())
    }

    async fn prepare(
        &self,
        _spec: &SandboxSpec,
        _bindings: &oath_execution::sandbox::HostBindings,
    ) -> Result<oath_execution::sandbox::PreparedSandbox, oath_execution::sandbox::SandboxRefusal>
    {
        self.entered.notify_one();
        self.released.notified().await;
        Err(oath_execution::sandbox::SandboxRefusal {
            reason: oath_core::sandbox::SandboxDenialReason::BackendUnavailable,
            detail: "held for the test, then refused".to_owned(),
        })
    }

    fn spawn(
        &self,
        _prepared: &oath_execution::sandbox::PreparedSandbox,
        _sandbox: oath_core::ids::SandboxId,
        _cwd: &str,
        _command: &CommandLine,
        _stdin: bool,
    ) -> std::io::Result<oath_execution::sandbox::Spawned> {
        Err(std::io::Error::other("this backend launches nothing"))
    }

    fn signal(
        &self,
        _launcher_pid: u32,
        _signal: oath_execution::sandbox::ProcessSignal,
    ) -> std::io::Result<()> {
        Ok(())
    }
}

// (as built): a turn may wait on its person's answer and on an approval from
// one response. The person's next prompt answers the question, and is reported
// as the turn still waiting, on the approval alone, never as a refusal of an
// answer that was taken; answering the approval then lets the turn go on, its
// model shown the answer.
#[tokio::test]
async fn a_prompt_answering_a_question_beside_a_pending_approval_reports_the_turn_still_waiting() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let (host, session_id) = started(
        &lab,
        &[
            at_once(&[
                (
                    "person.ask",
                    serde_json::json!({ "question": "Which branch?", "choices": [] }),
                ),
                ("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
            ]),
            text("on dev, and it returns 42"),
        ],
    )
    .await;
    let waited = host
        .prompt(
            session_id,
            "read it on the right branch",
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    let question_id = waited.waiting_on_question.expect("it asked");
    assert_eq!(
        waited.waiting_on.len(),
        1,
        "and it waits on the read's approval"
    );

    let answered = host
        .prompt(session_id, "dev", Cancellation::new())
        .await
        .expect("an answer that was taken is not refused");
    assert_eq!(answered.turn_id, waited.turn_id);
    assert_eq!(answered.outcome, LoopOutcome::Waiting);
    assert_eq!(answered.status, TurnStatus::Waiting);
    assert_eq!(
        answered.waiting_on, waited.waiting_on,
        "on the approval alone"
    );
    assert!(answered.waiting_on_question.is_none());
    assert!(!answered.paused);
    let asked = lab.question(question_id);
    assert_eq!(asked.status, PersonQuestionStatus::Answered);
    assert_eq!(asked.answer.as_deref(), Some("dev"));

    oath_execution::ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
    .resolve(
        waited.waiting_on[0],
        oath_core::capability::ApprovalResolution::AllowedOnce,
        lab.person(session_id),
    )
    .unwrap();
    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id, "the same turn goes on");
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete, "{resumed:?}");
    let turn_resumed = lab
        .events(session_id)
        .into_iter()
        .rev()
        .find(|e| matches!(e.payload, DomainEvent::TurnResumed(_)))
        .unwrap();
    assert_eq!(
        compiled_after(&lab, session_id, turn_resumed.global_seq, "person.ask"),
        vec![true],
        "the resumed turn's model is shown the answer"
    );
}

// (as built): a process that ends after the turn's wait on it was checked and
// before the turn wrote `turn.waiting` is told of to no one yet waiting, and a
// listener that missed the telling has nothing to find while the turn still
// runs. The turn resumes itself once its wait is written, rather than waiting
// on an end that has come.
#[tokio::test]
async fn a_process_that_ends_before_its_wait_is_written_does_not_strand_the_turn() {
    let lab = Lab::new();
    let (setup, session_id) = started(&lab, &[text("ready")]).await;
    setup
        .prompt(session_id, "get ready", Cancellation::new())
        .await
        .unwrap();
    drop(setup);
    let process_id = lab.left_running(session_id, lab.root(session_id));
    let backend = Arc::new(HeldBackend::default());
    let host = lab
        .host(&[
            at_once(&[
                (
                    "process.wait",
                    serde_json::json!({ "process_ids": [process_id] }),
                ),
                (
                    "exec",
                    serde_json::json!({ "argv": ["sh", "-c", "true"], "timeout_ms": 10000 }),
                ),
            ]),
            text("the server stopped"),
        ])
        .with_sandbox_backend(
            Arc::clone(&backend) as Arc<dyn oath_execution::sandbox::SandboxBackend>
        );
    let turn = host.prompt(session_id, "wait for the server", Cancellation::new());
    let meanwhile = async {
        // The wait was checked, its process running, and the response's
        // next call is in flight: the process ends now.
        backend.entered.notified().await;
        assert!(
            lab.calls(session_id, "process.wait")
                .iter()
                .all(|(_, status, _)| *status == OperationStatus::Requested),
            "the wait is held"
        );
        lab.end(session_id, process_id, 0);
        backend.released.notify_one();
    };
    let (outcome, ()) = tokio::join!(turn, meanwhile);
    let outcome = outcome.unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("the server stopped")
    );
    assert_eq!(lab.count(session_id, "turn.waiting"), 1, "it did wait");
    let (_, status, said) = &lab.calls(session_id, "process.wait")[0];
    assert_eq!(*status, OperationStatus::Completed);
    assert!(said.as_deref().unwrap().contains("Exited"), "{said:?}");
    assert!(!host.resumable_sessions().unwrap().contains(&session_id));
    host.shutdown().await;
}

// A turn whose calls went past its tool-call limit as it asked the person waits
// for the answer and resumes to its last call, offered no tools and told the
// limit is reached, and ends stopped by it with that call's answer: the refusal
// of the call past the limit was never recorded, and an asked question counts as
// the tool call it was charged, so the resumed turn reads its calls as spent.
#[tokio::test]
async fn a_turn_past_its_tool_call_limit_that_waits_resumes_to_its_last_call() {
    let lab = Lab::new();
    let limits = oath_runtime::TurnLimits {
        max_tool_calls: Some(2),
        ..oath_runtime::TurnLimits::default()
    };
    let read = serde_json::json!({ "path": "src/lib.rs" }).to_string();
    let asked =
        serde_json::json!({ "question": "Which branch?", "choices": ["main", "dev"] }).to_string();
    let past_the_limit = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [
            { "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file", "arguments": read },
            { "kind": "TOOL_CALL", "call_id": "2", "name": "person.ask", "arguments": asked },
            { "kind": "TOOL_CALL", "call_id": "3", "name": "inspect.file", "arguments": read }
        ]
    });
    let first = lab.host_within(&[past_the_limit], Some(limits));
    let session_id = first.create_session("look after the server").await.unwrap();
    let waited = first
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.expect("it waits on a question");
    first.shutdown().await;
    drop(first);

    let said = "I read src/lib.rs and asked which branch; the change is still to make.";
    let restarted = lab.host_within(&[text(said)], Some(limits));
    restarted
        .answer_question(lab.person(session_id), question_id, "dev")
        .unwrap();
    let resumed = restarted
        .resume(session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id);
    assert_eq!(resumed.outcome, LoopOutcome::BudgetExhausted, "{resumed:?}");
    let failure = resumed.failure.as_deref().unwrap();
    assert!(
        failure.contains("tool calls reached its limit of 2"),
        "{failure}"
    );
    assert_eq!(resumed.assistant_message.as_deref(), Some(said));
    let turn_resumed = lab
        .events(session_id)
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::TurnResumed(_)))
        .unwrap();
    assert_eq!(
        compiled_after(&lab, session_id, turn_resumed.global_seq, "host.tool_limit"),
        vec![true],
        "the resumed turn's last call is told the limit is reached"
    );
}

// A turn that waits after a call whose answer was lost, charged the most it was
// admitted, resumes still charged it: the call after the wait is admitted what
// the turn's limit has left after that charge, not what it would have left had
// the lost call cost nothing.
#[tokio::test]
async fn a_turn_resumed_after_a_lost_answer_is_still_charged_what_that_call_was_admitted() {
    let lab = Lab::new();
    // The scripted model's whole output, and a hundred tokens more.
    let limits = oath_runtime::TurnLimits {
        resources: oath_core::budget::ResourceLimits {
            max_output_tokens: Some(8_192 + 100),
            ..oath_core::budget::ResourceLimits::default()
        },
        ..oath_runtime::TurnLimits::default()
    };
    let lost = serde_json::json!({
        "kind": "FAIL", "class": "NETWORK",
        "message": "the response could not be read", "billed": "UNKNOWN"
    });
    let first = lab.host_within(
        &[lost, ask("Which branch?", &["main", "dev"])],
        Some(limits),
    );
    let session_id = first.create_session("look after the server").await.unwrap();
    let waited = first
        .prompt(session_id, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.expect("it waits on a question");
    first.shutdown().await;
    drop(first);

    let restarted = lab.host_within(&[text("opened it on dev")], Some(limits));
    restarted
        .answer_question(lab.person(session_id), question_id, "dev")
        .unwrap();
    let resumed = restarted
        .resume(session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id);
    let admitted: Vec<u64> = lab
        .events(session_id)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::InferenceInvocationStarted(s) => s.admitted.map(|a| a.output_tokens),
            _ => None,
        })
        .collect();
    assert_eq!(admitted.len(), 3, "{admitted:?}");
    assert_eq!(
        admitted[0], 8_192,
        "the lost call, admitted all it could produce"
    );
    assert!(admitted[1] <= 100, "{admitted:?}: what the charge left");
    assert!(
        admitted[2] <= 100,
        "{admitted:?}: the resumed turn still counts the lost call"
    );
}
