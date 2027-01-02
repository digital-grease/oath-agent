//! A host's recovery at start settles what its predecessor left.
//!
//! A stopped host leaves what a turn had committed when it stopped. These
//! tests write that state with the commits a turn makes, each stopped at a
//! different point, and start a host over it: a real process killed at a
//! named point is fault injection. That a real call's record is caused by the
//! event its operation was authorized under, which recovery reads, is pinned by
//! each store-local tool's own tests.

use std::sync::Arc;

use oath_core::event::{
    ContentRef, DispatchedFile, DomainEvent, EventEnvelope, MemoryProposalRefused, NewEvent,
    OperationAuthorized, OperationDispatched, OperationStarted, StreamRef, ToolCallRequested,
    TurnStarted,
};
use oath_core::ids::{AgentId, EventId, OperationId, SessionId, TaskId, TurnId, WorkspaceId};
use oath_core::inference::InvocationStatus;
use oath_core::memory::Proposer;
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::session::{LoopOutcome, Turn, TurnStatus};
use oath_core::task::TaskStatus;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_runtime::recovery::{HostKind, HostRecovery, Recovered};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{inference, operation, session, task};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    cas: Arc<LocalCasArtifactStore>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let cas = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let artifacts: Arc<dyn ArtifactStore> = cas.clone();
        Self {
            dir,
            db,
            writer,
            cas,
            artifacts,
            clock,
        }
    }

    fn runtime(&self) -> InProcessSessionRuntime {
        self.scripted(&[text("done")])
    }

    fn scripted(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        // Beside the workspace, never above it: no session works within
        // the directory the host keeps its views.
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

    /// Start a host over this lab's store, as `kind`: recovery, then the
    /// runtime it serves with.
    fn start(&self, kind: HostKind) -> (InProcessSessionRuntime, Recovered) {
        let mut recovery = HostRecovery::begin(
            kind,
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
        .unwrap();
        recovery.before_runtime(self.dir.path(), &self.cas).unwrap();
        let runtime = self.runtime();
        let recovered = recovery.finish(&runtime).unwrap();
        (runtime, recovered)
    }

    /// A session with one turn run to its end, so that it has a root agent,
    /// a task and a workspace, as a host leaves one between turns.
    fn session(&self) -> Session {
        let runtime = self.runtime();
        let session_id = block_on(runtime.create_session("look after the answer")).unwrap();
        block_on(runtime.prompt(session_id, "hello", Cancellation::new())).unwrap();
        let row = session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap();
        let events = self.events(&EventQuery::for_session(session_id));
        Session {
            id: session_id,
            principal: row.principal_id,
            agent: row.root_agent_id.unwrap(),
            task: row.current_task_id.unwrap(),
            workspace: events.iter().find_map(|e| e.workspace_id).unwrap(),
            last: events.last().unwrap().id,
        }
    }

    /// A turn of `session` that its host was running when it stopped.
    fn running_turn(&self, session: &Session) -> TurnId {
        let turn_id: TurnId = self.writer.ids().next();
        let started = self
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::turn(turn_id),
                    self.clock.now(),
                    DomainEvent::TurnStarted(TurnStarted {
                        turn_id,
                        trigger_event_id: session.last,
                        intent: None,
                        budget_id: None,
                    }),
                )
                .principal(session.principal)
                .session(session.id)
                .turn(turn_id)
                .task(session.task)
                .agent(session.agent)
                .build(),
                vec![StateMutation::InsertTurn(Box::new(Turn {
                    id: turn_id,
                    session_id: session.id,
                    task_id: Some(session.task),
                    root_agent_id: session.agent,
                    agent_id: Some(session.agent),
                    status: TurnStatus::Running,
                    started_at: self.clock.now(),
                    completed_at: None,
                    trigger_event_id: session.last,
                    intent: None,
                    budget_id: None,
                }))],
            )
            .unwrap();
        let _ = started;
        turn_id
    }

    /// A turn of `session` its host was running when it stopped, admitted
    /// unattended with `calls` model calls of its own allocation, having
    /// started `made` of them. Returns the turn and its budget.
    fn running_unattended_turn(
        &self,
        session: &Session,
        calls: u64,
        made: u64,
    ) -> (TurnId, oath_core::ids::BudgetId) {
        let turn_id: TurnId = self.writer.ids().next();
        let budget_id: oath_core::ids::BudgetId = self.writer.ids().next();
        let intent = Some(oath_core::session::TurnIntent::Unattended);
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::turn(turn_id),
                    self.clock.now(),
                    DomainEvent::TurnStarted(TurnStarted {
                        turn_id,
                        trigger_event_id: session.last,
                        intent,
                        budget_id: Some(budget_id),
                    }),
                )
                .principal(session.principal)
                .session(session.id)
                .turn(turn_id)
                .task(session.task)
                .agent(session.agent)
                .build(),
                vec![
                    StateMutation::InsertBudget(Box::new(oath_core::budget::Budget {
                        id: budget_id,
                        owner: oath_core::budget::BudgetOwner::Turn(turn_id),
                        parent_budget_id: None,
                        limits: oath_core::budget::ResourceLimits {
                            max_calls: Some(calls),
                            max_tool_calls: Some(64),
                            ..Default::default()
                        },
                        max_no_progress_iterations: Some(8),
                        created_at: self.clock.now(),
                    })),
                    StateMutation::InsertTurn(Box::new(Turn {
                        id: turn_id,
                        session_id: session.id,
                        task_id: Some(session.task),
                        root_agent_id: session.agent,
                        agent_id: Some(session.agent),
                        status: TurnStatus::Running,
                        started_at: self.clock.now(),
                        completed_at: None,
                        trigger_event_id: session.last,
                        intent,
                        budget_id: Some(budget_id),
                    })),
                ],
            )
            .unwrap();
        // The calls it had started, as the ledger records each.
        for _ in 0..made {
            self.writer
                .commit(
                    NewEvent::builder(
                        StreamRef::turn(turn_id),
                        self.clock.now(),
                        DomainEvent::InferenceInvocationStarted(
                            oath_core::event::InferenceInvocationStarted {
                                invocation_id: self.writer.ids().next(),
                                route_decision_id: self.writer.ids().next(),
                                context_manifest_id: self.writer.ids().next(),
                                attempt_index: 1,
                                retry_of_invocation_id: None,
                                continues_invocation_id: None,
                                retry_reason: None,
                                admitted: None,
                            },
                        ),
                    )
                    .principal(session.principal)
                    .session(session.id)
                    .turn(turn_id)
                    .task(session.task)
                    .agent(session.agent)
                    .build(),
                    Vec::new(),
                )
                .unwrap();
        }
        (turn_id, budget_id)
    }

    /// A call's arguments as a turn records them: inline, or held in an
    /// artifact when too large to be.
    fn arguments(&self, arguments: &serde_json::Value) -> ContentRef {
        let text = arguments.to_string();
        if text.len() <= oath_core::event::MAX_INLINE_CONTENT_BYTES {
            return ContentRef::inline(text).unwrap();
        }
        let held = self
            .artifacts
            .put(
                text.as_bytes(),
                oath_store::artifact::PutRequest::new(
                    oath_core::artifact::ArtifactKind::Blob,
                    "application/json",
                ),
            )
            .unwrap();
        ContentRef::artifact(held.id, "a call's arguments").unwrap()
    }

    /// A call of `tool` in `turn`, journaled as far as `reached`, as the
    /// turn's commits leave it. Returns the operation and the event its call's
    /// effects would cite as their cause.
    fn call(
        &self,
        session: &Session,
        turn: TurnId,
        tool: &str,
        arguments: serde_json::Value,
        strategy: RecoveryStrategy,
        reached: Reached,
    ) -> (OperationId, EventId) {
        let operation_id: OperationId = self.writer.ids().next();
        let envelope = |stream: StreamRef, payload: DomainEvent, cause: Option<EventId>| {
            let mut event = NewEvent::builder(stream, self.clock.now(), payload)
                .principal(session.principal)
                .session(session.id)
                .turn(turn)
                .task(session.task)
                .agent(session.agent)
                .workspace(session.workspace);
            if let Some(cause) = cause {
                event = event.caused_by(cause);
            }
            event.build()
        };
        let requested = self
            .writer
            .commit(
                envelope(
                    StreamRef::turn(turn),
                    DomainEvent::ToolCallRequested(ToolCallRequested {
                        operation_id,
                        tool_name: tool.to_owned(),
                        arguments: self.arguments(&arguments),
                        place: None,
                    }),
                    None,
                ),
                vec![StateMutation::InsertOperation(Box::new(Operation {
                    id: operation_id,
                    kind: tool.to_owned(),
                    principal_id: session.principal,
                    agent_id: Some(session.agent),
                    task_id: Some(session.task),
                    status: OperationStatus::Requested,
                    idempotency_key: None,
                    recovery_strategy: strategy,
                    input_ref: None,
                    output_ref: None,
                    requested_at: self.clock.now(),
                    started_at: None,
                    dispatched_at: None,
                    finished_at: None,
                    error: None,
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
                }))],
            )
            .unwrap()
            .id;
        if reached == Reached::Requested {
            return (operation_id, requested);
        }
        let authorized = self
            .writer
            .commit(
                envelope(
                    StreamRef::operation(operation_id),
                    DomainEvent::OperationAuthorized(OperationAuthorized {
                        operation_id,
                        capabilities: Vec::new(),
                        grant_ids: Vec::new(),
                    }),
                    Some(requested),
                ),
                vec![StateMutation::SetOperationStatus {
                    operation_id,
                    status: OperationStatus::Authorized,
                    error: None,
                }],
            )
            .unwrap()
            .id;
        if reached == Reached::Authorized {
            return (operation_id, requested);
        }
        let started = self
            .writer
            .commit(
                envelope(
                    StreamRef::operation(operation_id),
                    DomainEvent::OperationStarted(OperationStarted {
                        operation_id,
                        kind: tool.to_owned(),
                        recovery_strategy: strategy,
                    }),
                    Some(authorized),
                ),
                vec![StateMutation::SetOperationStatus {
                    operation_id,
                    status: OperationStatus::Started,
                    error: None,
                }],
            )
            .unwrap()
            .id;
        let Reached::Dispatched(files) = reached else {
            return (operation_id, requested);
        };
        self.writer
            .commit(
                envelope(
                    StreamRef::operation(operation_id),
                    DomainEvent::OperationDispatched(OperationDispatched {
                        operation_id,
                        files,
                    }),
                    Some(started),
                ),
                vec![StateMutation::DispatchOperation { operation_id }],
            )
            .unwrap();
        (operation_id, requested)
    }

    fn events(&self, query: &EventQuery) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(query)
            .unwrap()
    }

    fn system_types(&self) -> Vec<String> {
        self.events(&EventQuery::for_stream(StreamRef::system()))
            .into_iter()
            .map(|e| e.event_type.as_str().to_owned())
            .filter(|t| t.starts_with("recovery."))
            .collect()
    }

    fn recovery_started(&self) -> Vec<EventId> {
        self.events(&EventQuery::for_stream(StreamRef::system()))
            .into_iter()
            .filter(|e| e.event_type.as_str() == "recovery.started")
            .map(|e| e.id)
            .collect()
    }

    fn operation(&self, operation_id: OperationId) -> Operation {
        operation::get(&self.db.reader().unwrap(), operation_id)
            .unwrap()
            .unwrap()
    }

    /// The event that settled `operation_id`, its type and its cause.
    fn settled_by(&self, operation_id: OperationId) -> EventEnvelope {
        self.events(&EventQuery::for_stream(StreamRef::operation(operation_id)))
            .into_iter()
            .rev()
            .find(|e| {
                e.payload.operation_ending().is_some()
                    || e.event_type.as_str() == "operation.completed"
            })
            .expect("the operation's settling event")
    }

    fn turn(&self, turn_id: TurnId) -> Turn {
        session::get_turn(&self.db.reader().unwrap(), turn_id)
            .unwrap()
            .unwrap()
    }

    fn outcome(&self, turn_id: TurnId) -> LoopOutcome {
        self.events(&EventQuery::for_stream(StreamRef::turn(turn_id)))
            .into_iter()
            .find_map(|e| match e.payload {
                DomainEvent::TurnCompleted(done) => Some(done.outcome),
                _ => None,
            })
            .expect("the turn ended")
    }

    fn require_approval_to_read(&self) {
        use oath_core::capability::{
            GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
            ResourceMatch,
        };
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
                    DomainEvent::PolicyRuleCreated(oath_core::event::PolicyRuleCreated::from(
                        &rule,
                    )),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }

    fn workspace_file(&self, path: &str) -> std::path::PathBuf {
        self.dir.path().join("workspace").join(path)
    }
}

struct Session {
    id: SessionId,
    principal: oath_core::ids::PrincipalId,
    agent: AgentId,
    task: TaskId,
    workspace: WorkspaceId,
    last: EventId,
}

/// How far a call's journal got before its host stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reached {
    Requested,
    Authorized,
    Started,
    Dispatched(Vec<DispatchedFile>),
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn digest(content: &str) -> String {
    oath_execution::capability::content_hash(content.as_bytes())
}

// A daemon records its recovery at every start, before it serves, nothing found
// included; an embedded command records nothing when it finds nothing, so a
// start adds no rows.
#[test]
fn a_command_that_finds_nothing_records_nothing_and_a_daemon_records_every_start() {
    let lab = Lab::new();
    lab.session();
    // The session's route lease is held for its task between turns, and a
    // host that starts ends it: a change.
    let (_, first) = lab.start(HostKind::Embedded);
    assert_eq!(first.counts.leases_ended, 1);
    assert!(first.completed.is_some());
    let recorded = lab.system_types().len();

    let (_, quiet) = lab.start(HostKind::Embedded);
    assert_eq!(quiet.completed, None);
    assert_eq!(quiet.counts, oath_core::event::RecoveryCounts::default());
    assert_eq!(
        lab.system_types().len(),
        recorded,
        "{:?}",
        lab.system_types()
    );

    let (_, daemon) = lab.start(HostKind::Daemon);
    assert_eq!(
        lab.system_types()[recorded..],
        ["recovery.started", "recovery.completed"]
    );
    let completed = lab
        .events(&EventQuery::for_stream(StreamRef::system()))
        .into_iter()
        .find(|e| Some(e.id) == daemon.completed)
        .expect("the completion is the one reported");
    assert_eq!(
        completed.causation_id,
        lab.recovery_started().last().copied()
    );
    assert_eq!(completed.principal_id, None, "no principal at start");
    match completed.payload {
        DomainEvent::RecoveryCompleted(done) => {
            assert_eq!(done.counts, oath_core::event::RecoveryCounts::default());
        }
        other => panic!("{other:?}"),
    }
}

// A turn its host was running ends `INTERRUPTED` beside `FAILED`, its task left
// to continue; each call is settled by how far it got, and nothing is run
// again. What never left the host is `CANCELLED`; an effect that may have left
// is `UNKNOWN`.
#[test]
fn a_turn_its_host_stopped_is_interrupted_and_each_call_is_settled_by_how_far_it_got() {
    let lab = Lab::new();
    let session = lab.session();
    let turn = lab.running_turn(&session);
    let exec = serde_json::json!({ "program": "touch", "args": ["sent"] });
    let ambiguous = RecoveryStrategy::NonIdempotentAmbiguous;
    let (requested, _) = lab.call(
        &session,
        turn,
        "exec",
        exec.clone(),
        ambiguous,
        Reached::Requested,
    );
    let (authorized, _) = lab.call(
        &session,
        turn,
        "exec",
        exec.clone(),
        ambiguous,
        Reached::Authorized,
    );
    let (started, _) = lab.call(
        &session,
        turn,
        "exec",
        exec.clone(),
        ambiguous,
        Reached::Started,
    );
    let (sent, _) = lab.call(
        &session,
        turn,
        "exec",
        exec,
        ambiguous,
        Reached::Dispatched(Vec::new()),
    );
    let (read, _) = lab.call(
        &session,
        turn,
        "inspect.file",
        serde_json::json!({ "path": "src/lib.rs" }),
        RecoveryStrategy::SafeRetry,
        Reached::Started,
    );
    let (never_launched, _) = lab.call(
        &session,
        turn,
        "process.start",
        serde_json::json!({ "program": "sleep", "args": ["60"] }),
        RecoveryStrategy::ReconcileSupervisor,
        Reached::Dispatched(Vec::new()),
    );
    let task_before = task::get_state(&lab.db.reader().unwrap(), session.task)
        .unwrap()
        .unwrap()
        .status;

    let (_, recovered) = lab.start(HostKind::Embedded);

    assert_eq!(lab.turn(turn).status, TurnStatus::Failed);
    assert_eq!(lab.outcome(turn), LoopOutcome::Interrupted);
    assert_eq!(
        task::get_state(&lab.db.reader().unwrap(), session.task)
            .unwrap()
            .unwrap()
            .status,
        task_before,
        "its task is not ended: it continues in a new turn"
    );
    for (operation_id, status) in [
        (requested, OperationStatus::Cancelled),
        (authorized, OperationStatus::Cancelled),
        (started, OperationStatus::Cancelled),
        (sent, OperationStatus::Unknown),
        (read, OperationStatus::Cancelled),
        (never_launched, OperationStatus::Cancelled),
    ] {
        assert_eq!(lab.operation(operation_id).status, status, "{operation_id}");
    }
    let unknown = lab.settled_by(sent);
    match &unknown.payload {
        DomainEvent::OperationUnknown(unknown) => {
            // Words, naming the call by its tool and target.
            assert!(
                unknown
                    .reason
                    .contains("could not confirm the result, so it did not retry it"),
                "{}",
                unknown.reason
            );
            assert!(
                unknown.reason.contains("exec (touch sent)"),
                "{}",
                unknown.reason
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(unknown.turn_id, Some(turn), "named by the turn it ran in");
    let started_by = lab.recovery_started();
    assert_eq!(
        started_by.len(),
        1,
        "a command that changed something records it"
    );
    for operation_id in [requested, authorized, started, sent, read, never_launched] {
        assert_eq!(
            lab.settled_by(operation_id).causation_id,
            Some(started_by[0]),
            "every change is caused by recovery.started"
        );
    }
    assert_eq!(recovered.counts.turns_interrupted, 1);
    assert_eq!(recovered.counts.operations_cancelled, 5);
    assert_eq!(recovered.counts.operations_unknown, 1);
    assert!(recovered.completed.is_some());

    // Idempotent. A second start finds nothing and records nothing.
    let before = lab.events(&EventQuery::default()).len();
    let (_, again) = lab.start(HostKind::Embedded);
    assert_eq!(again.completed, None);
    assert_eq!(lab.events(&EventQuery::default()).len(), before);
    assert_eq!(lab.operation(sent).status, OperationStatus::Unknown);
}

// A patch's mark carries each file's digest before and after, and the files say
// whether it landed.
#[test]
fn a_patch_its_host_stopped_is_settled_by_what_its_files_hold() {
    let lab = Lab::new();
    let session = lab.session();
    let turn = lab.running_turn(&session);
    let before = "pub fn answer() -> u8 { 42 }\n";
    let after = "pub fn answer() -> u8 { 43 }\n";
    let patch = |path: &str, after: &str| {
        lab.call(
            &session,
            turn,
            "patch",
            serde_json::json!({ "path": path }),
            RecoveryStrategy::JournalReconcile,
            Reached::Dispatched(vec![DispatchedFile {
                path: path.to_owned(),
                before: Some(digest(before)),
                after: Some(digest(after)),
                target: None,
            }]),
        )
        .0
    };
    std::fs::write(lab.workspace_file("src/landed.rs"), after).unwrap();
    let landed = patch("src/landed.rs", after);
    std::fs::write(lab.workspace_file("src/untouched.rs"), before).unwrap();
    let untouched = patch("src/untouched.rs", after);
    std::fs::write(lab.workspace_file("src/changed.rs"), "someone else's\n").unwrap();
    let changed = patch("src/changed.rs", after);
    // A file the patch would create, found created.
    std::fs::write(lab.workspace_file("src/created.rs"), after).unwrap();
    let (created, _) = lab.call(
        &session,
        turn,
        "patch",
        serde_json::json!({ "path": "src/created.rs" }),
        RecoveryStrategy::JournalReconcile,
        Reached::Dispatched(vec![DispatchedFile {
            path: "src/created.rs".to_owned(),
            before: None,
            after: Some(digest(after)),
            target: None,
        }]),
    );
    // A mark written before marks named their files has none: nothing to
    // compare.
    let (unmarked, _) = lab.call(
        &session,
        turn,
        "patch",
        serde_json::json!({ "path": "src/lib.rs" }),
        RecoveryStrategy::JournalReconcile,
        Reached::Dispatched(Vec::new()),
    );

    let (_, recovered) = lab.start(HostKind::Embedded);

    assert_eq!(lab.operation(landed).status, OperationStatus::Completed);
    assert_eq!(lab.operation(untouched).status, OperationStatus::Cancelled);
    assert_eq!(lab.operation(changed).status, OperationStatus::Unknown);
    assert_eq!(lab.operation(created).status, OperationStatus::Completed);
    assert_eq!(lab.operation(unmarked).status, OperationStatus::Unknown);
    assert_eq!(recovered.counts.operations_completed, 2);
    match lab.settled_by(landed).payload {
        DomainEvent::OperationCompleted(done) => match done.observation {
            ContentRef::Inline { text, .. } => {
                assert!(text.contains("its files hold what it wrote"), "{text}");
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

// What this host's own store records is read from the
// store, and a person is never asked what the store can answer.
#[test]
fn a_call_that_records_in_the_store_is_settled_by_whether_its_record_is_there() {
    let lab = Lab::new();
    let session = lab.session();
    let turn = lab.running_turn(&session);
    let registry = RecoveryStrategy::ReconcileAgentRegistry;
    let propose = serde_json::json!({ "type": "FACT", "content": "the answer is 42" });
    let (recorded, requested_by) = lab.call(
        &session,
        turn,
        "memory.propose",
        propose.clone(),
        registry,
        Reached::Dispatched(Vec::new()),
    );
    // What the call committed before its host stopped, caused by its
    // request as the call's own commit is.
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session.id),
                lab.clock.now(),
                DomainEvent::MemoryProposalRefused(MemoryProposalRefused {
                    proposed_by: Proposer::Agent,
                    reason: "it names a secret".to_owned(),
                }),
            )
            .principal(session.principal)
            .session(session.id)
            .caused_by(requested_by)
            .build(),
            Vec::new(),
        )
        .unwrap();
    let (absent, _) = lab.call(
        &session,
        turn,
        "memory.propose",
        propose,
        registry,
        Reached::Dispatched(Vec::new()),
    );
    // The root is not a child that has ended: its cancellation did not
    // happen. An argument that names no agent says nothing.
    let (not_ended, _) = lab.call(
        &session,
        turn,
        "agents.cancel",
        serde_json::json!({ "agent_id": session.agent.to_string() }),
        registry,
        Reached::Dispatched(Vec::new()),
    );
    let (unnamed, _) = lab.call(
        &session,
        turn,
        "agents.cancel",
        serde_json::json!({}),
        registry,
        Reached::Dispatched(Vec::new()),
    );

    // A restart is settled by whether its new instance was admitted.
    let (restarted, restart_requested) = lab.call(
        &session,
        turn,
        "agents.restart",
        serde_json::json!({ "agent_id": session.agent.to_string() }),
        registry,
        Reached::Dispatched(Vec::new()),
    );
    let new_agent: AgentId = lab.writer.ids().next();
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::agent(new_agent),
                lab.clock.now(),
                DomainEvent::AgentAdmitted(oath_core::event::AgentAdmitted {
                    agent_id: new_agent,
                    profile_id: lab.writer.ids().next(),
                    task_id: session.task,
                    parent_agent_id: Some(session.agent),
                    root_agent_id: session.agent,
                    depth: 1,
                    budget_id: None,
                    workspace_id: None,
                    restart_of: Some(session.agent),
                }),
            )
            .principal(session.principal)
            .session(session.id)
            .caused_by(restart_requested)
            .build(),
            Vec::new(),
        )
        .unwrap();
    let (never_admitted, _) = lab.call(
        &session,
        turn,
        "agents.restart",
        serde_json::json!({ "agent_id": session.agent.to_string() }),
        registry,
        Reached::Dispatched(Vec::new()),
    );

    // A note's expiry is the call's effect as its creation is, and commits
    // caused by its request.
    let (expired, expire_requested) = lab.call(
        &session,
        turn,
        "memory.note",
        serde_json::json!({ "expire": "wmi_none" }),
        registry,
        Reached::Dispatched(Vec::new()),
    );
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::agent(session.agent),
                lab.clock.now(),
                DomainEvent::WorkingMemoryItemExpired(oath_core::event::WorkingMemoryItemExpired {
                    item_id: lab.writer.ids().next(),
                }),
            )
            .principal(session.principal)
            .session(session.id)
            .caused_by(expire_requested)
            .build(),
            Vec::new(),
        )
        .unwrap();

    lab.start(HostKind::Embedded);

    assert_eq!(lab.operation(expired).status, OperationStatus::Completed);
    assert_eq!(lab.operation(restarted).status, OperationStatus::Completed);
    assert_eq!(
        lab.operation(never_admitted).status,
        OperationStatus::Cancelled
    );
    assert_eq!(lab.operation(recorded).status, OperationStatus::Completed);
    assert_eq!(lab.operation(absent).status, OperationStatus::Cancelled);
    assert_eq!(lab.operation(not_ended).status, OperationStatus::Cancelled);
    assert_eq!(lab.operation(unnamed).status, OperationStatus::Unknown);
}

// A publish is marked before its journal opens, and no journal means no file
// changed.
#[test]
fn a_publish_its_host_stopped_before_its_journal_opened_never_ran() {
    let lab = Lab::new();
    let session = lab.session();
    let turn = lab.running_turn(&session);
    let (publish, _) = lab.call(
        &session,
        turn,
        "changeset.publish",
        serde_json::json!({ "changeset_id": "changeset_none" }),
        RecoveryStrategy::JournalReconcile,
        Reached::Dispatched(Vec::new()),
    );
    lab.start(HostKind::Embedded);
    let settled = lab.settled_by(publish);
    match settled.payload {
        DomainEvent::OperationCancelled(cancelled) => {
            assert!(
                cancelled.reason.contains("before its publish began"),
                "{}",
                cancelled.reason
            );
        }
        other => panic!("{other:?}"),
    }
}

// A call held by a turn that waits durably is left for that turn; the same call
// of a turn its host was running is cancelled and its question withdrawn, since
// no turn is left to resume with the answer.
#[test]
fn a_held_call_is_left_while_its_turn_waits_and_withdrawn_when_its_turn_was_interrupted() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let runtime = lab.scripted(&[
        serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                        "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string() }]
        }),
        text("it returns 42"),
    ]);
    let session_id = block_on(runtime.create_session("read the answer")).unwrap();
    let waited =
        block_on(runtime.prompt(session_id, "what does lib.rs return?", Cancellation::new()))
            .unwrap();
    assert_eq!(waited.status, TurnStatus::Waiting);
    let question = oath_store::repository::approval::list_pending(&lab.db.reader().unwrap())
        .unwrap()
        .pop()
        .unwrap();
    let held = question.operation_id.unwrap();
    let turn = waited.turn_id;
    let status = |lab: &Lab| {
        oath_store::repository::approval::get(&lab.db.reader().unwrap(), question.id)
            .unwrap()
            .unwrap()
            .status
    };

    // Waiting: left, and its question with it.
    lab.start(HostKind::Embedded);
    assert_eq!(lab.turn(turn).status, TurnStatus::Waiting);
    assert_eq!(lab.operation(held).status, OperationStatus::Requested);
    assert_eq!(status(&lab), oath_core::capability::ApprovalStatus::Pending);

    // Resumed, and stopped again while it ran.
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn),
                lab.clock.now(),
                DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id: turn }),
            )
            .session(session_id)
            .build(),
            vec![StateMutation::ResumeTurn { turn_id: turn }],
        )
        .unwrap();
    lab.start(HostKind::Embedded);
    assert_eq!(lab.outcome(turn), LoopOutcome::Interrupted);
    assert_eq!(lab.operation(held).status, OperationStatus::Cancelled);
    assert_eq!(
        status(&lab),
        oath_core::capability::ApprovalStatus::Cancelled,
        "its question is withdrawn"
    );
    let withdrawn = lab
        .events(&EventQuery::for_stream(StreamRef::task(question.task_id)))
        .into_iter()
        .find(|e| e.event_type.as_str() == "approval.cancelled")
        .unwrap();
    assert_eq!(
        withdrawn.causation_id,
        lab.recovery_started().last().copied()
    );
}

// A root's question to its person is left pending while its turn waits on it,
// and withdrawn when its host stopped the turn while it ran, since no turn then
// waits to be told the answer.
#[test]
fn a_question_is_left_while_its_turn_waits_and_withdrawn_when_its_turn_was_interrupted() {
    let lab = Lab::new();
    let runtime = lab.scripted(&[serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "person.ask",
                    "arguments": serde_json::json!({ "question": "Which branch?" }).to_string() }]
    })]);
    let session_id = block_on(runtime.create_session("open the pull request")).unwrap();
    let waited = block_on(runtime.prompt(session_id, "open it", Cancellation::new())).unwrap();
    assert_eq!(waited.status, TurnStatus::Waiting);
    let question_id = waited.waiting_on_question.unwrap();
    let turn = waited.turn_id;
    let status = |lab: &Lab| {
        oath_store::repository::person_question::get(&lab.db.reader().unwrap(), question_id)
            .unwrap()
            .unwrap()
            .status
    };
    drop(runtime);

    lab.start(HostKind::Embedded);
    assert_eq!(lab.turn(turn).status, TurnStatus::Waiting);
    assert_eq!(
        status(&lab),
        oath_core::session::PersonQuestionStatus::Pending
    );

    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn),
                lab.clock.now(),
                DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id: turn }),
            )
            .session(session_id)
            .build(),
            vec![StateMutation::ResumeTurn { turn_id: turn }],
        )
        .unwrap();
    lab.start(HostKind::Embedded);
    assert_eq!(lab.outcome(turn), LoopOutcome::Interrupted);
    assert_eq!(
        status(&lab),
        oath_core::session::PersonQuestionStatus::Withdrawn,
        "its question is withdrawn"
    );
    let events = lab.events(&EventQuery::for_session(session_id));
    let interrupted = events
        .iter()
        .rfind(|e| matches!(e.payload, DomainEvent::TurnCompleted(_)))
        .unwrap();
    let withdrawn = events
        .iter()
        .find(|e| e.event_type.as_str() == "session.question.withdrawn")
        .unwrap();
    assert_eq!(withdrawn.causation_id, Some(interrupted.id));
}

/// An invocation left in flight in a running turn, `admitted` what its start
/// says, ended by the next host's start: what it was billed, and the output
/// tokens its turn's spend counts after the call ended over before.
fn stopped_in_flight(
    admitted: Option<oath_core::inference::AdmittedSpend>,
) -> (Option<oath_core::inference::Billing>, u64) {
    let lab = Lab::new();
    let session = lab.session();
    let turn = lab.running_turn(&session);
    let earlier = lab
        .events(&EventQuery::for_session(session.id))
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::InferenceInvocationStarted(started) => Some(started),
            _ => None,
        })
        .unwrap();
    let mut invocation =
        inference::get_invocation(&lab.db.reader().unwrap(), earlier.invocation_id)
            .unwrap()
            .unwrap();
    invocation.id = lab.writer.ids().next();
    invocation.status = InvocationStatus::Started;
    invocation.completed_at = None;
    invocation.finish_reason = None;
    invocation.admitted = admitted;
    invocation.billing = None;
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::inference(invocation.id),
                lab.clock.now(),
                DomainEvent::InferenceInvocationStarted(
                    oath_core::event::InferenceInvocationStarted {
                        invocation_id: invocation.id,
                        route_decision_id: invocation.route_decision_id,
                        context_manifest_id: invocation.context_manifest_id,
                        attempt_index: 1,
                        retry_of_invocation_id: None,
                        continues_invocation_id: None,
                        retry_reason: None,
                        admitted,
                    },
                ),
            )
            .principal(session.principal)
            .session(session.id)
            .turn(turn)
            .task(session.task)
            .agent(session.agent)
            .build(),
            vec![StateMutation::InsertInferenceInvocation(Box::new(
                invocation.clone(),
            ))],
        )
        .unwrap();

    let spent = || {
        oath_runtime::agents::spend_of(
            lab.events(&EventQuery::for_session(session.id))
                .iter()
                .filter(|e| e.turn_id == Some(turn)),
        )
        .output_tokens
    };
    let before = spent();
    let (_, recovered) = lab.start(HostKind::Embedded);

    let ended = inference::get_invocation(&lab.db.reader().unwrap(), invocation.id)
        .unwrap()
        .unwrap();
    assert_eq!(ended.status, InvocationStatus::Unknown);
    assert_eq!(ended.usage.input_tokens, 0);
    assert_eq!(ended.usage.output_tokens, 0);
    assert_eq!(ended.usage.cost_micros, None);
    assert_eq!(recovered.counts.invocations_unknown, 1);
    let completion = lab
        .events(&EventQuery::for_stream(StreamRef::inference(invocation.id)))
        .pop()
        .unwrap();
    assert_eq!(
        completion.event_type.as_str(),
        "inference.invocation.completed"
    );
    assert_eq!(ended.finish_reason, None, "no answer, so no reason");
    match &completion.payload {
        DomainEvent::InferenceInvocationCompleted(done) => assert_eq!(
            done.finish_reason,
            oath_core::inference::FinishReason::Unknown,
            "not ERROR: nobody knows that the provider failed"
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        completion.turn_id,
        Some(turn),
        "recorded under the call's own turn"
    );
    assert_eq!(completion.causation_id, Some(lab.recovery_started()[0]));
    match &completion.payload {
        DomainEvent::InferenceInvocationCompleted(done) => {
            assert_eq!(
                done.billing, ended.billing,
                "the event says as the row does"
            );
        }
        other => panic!("{other:?}"),
    }
    (ended.billing, spent() - before)
}

// An invocation its host stopped is `UNKNOWN`, its usage not known, and, since
// it may have been billed while in flight, billed at most what its start
// recorded it was admitted, which its turn's spend counts.
#[test]
fn an_invocation_its_host_stopped_is_unknown_and_billed_at_most_what_it_was_admitted() {
    let admitted = oath_core::inference::AdmittedSpend {
        input_tokens: 2_000,
        output_tokens: 1_000,
        cost_micros: Some(21_000),
        searches: None,
    };
    assert_eq!(
        stopped_in_flight(Some(admitted)),
        (Some(oath_core::inference::Billing::AtMost), 1_000),
        "its turn's spend counts what it was admitted"
    );
}

// An invocation its host stopped whose start recorded nothing of what it was
// admitted, one started before admission was recorded, charges nothing, since
// nothing says what it could have cost.
#[test]
fn an_invocation_its_host_stopped_with_no_admission_recorded_charges_nothing() {
    assert_eq!(
        stopped_in_flight(None),
        (None, 0),
        "its turn's spend counts nothing of it"
    );
}

// Interrupting a turn does not end its task, which continues in a new turn;
// only a task's own end ends it.
#[test]
fn a_task_left_running_by_its_turn_is_not_failed_by_recovery() {
    let lab = Lab::new();
    let session = lab.session();
    lab.running_turn(&session);
    lab.start(HostKind::Embedded);
    let status = task::get_state(&lab.db.reader().unwrap(), session.task)
        .unwrap()
        .unwrap()
        .status;
    assert_ne!(status, TaskStatus::Failed);
    assert_ne!(status, TaskStatus::Cancelled);
}

impl Lab {
    /// A grant of `lifetime` held by `session`'s root, recorded as issuance
    /// records one.
    fn grant(
        &self,
        session: &Session,
        lifetime: oath_core::capability::GrantLifetime,
        issued_by: oath_core::capability::GrantIssuer,
        parent: Option<oath_core::ids::GrantId>,
        expires_at: Option<Timestamp>,
    ) -> oath_core::ids::GrantId {
        let grant = oath_core::capability::CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id: session.principal,
            subject: oath_core::capability::GrantSubject::Agent(session.agent),
            capability: "filesystem.read".parse().unwrap(),
            resource_scope: oath_core::capability::ResourceScope::Nothing,
            constraints: oath_core::capability::GrantConstraints::default(),
            issued_by,
            reason: "a test".to_owned(),
            parent_grant_id: parent,
            lifetime,
            delegation_policy: oath_core::capability::DelegationPolicy {
                allowed: false,
                max_depth: 0,
            },
            created_at: self.clock.now(),
            expires_at,
            consumed_at: None,
            held_for_operation_id: None,
            status: oath_core::capability::GrantStatus::Active,
        };
        let id = grant.id;
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::capability(id),
                    self.clock.now(),
                    DomainEvent::CapabilityGrantIssued(
                        oath_core::event::CapabilityGrantIssued::from(&grant),
                    ),
                )
                .principal(session.principal)
                .build(),
                vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
            )
            .unwrap();
        id
    }

    fn grant_status(&self, grant: oath_core::ids::GrantId) -> oath_core::capability::GrantStatus {
        oath_store::repository::grant::get(&self.db.reader().unwrap(), grant)
            .unwrap()
            .unwrap()
            .status
    }

    /// End `task` as its own completion would.
    fn end_task(&self, session: &Session, task_id: TaskId) {
        let state = task::get_state(&self.db.reader().unwrap(), task_id)
            .unwrap()
            .unwrap();
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(task_id),
                    self.clock.now(),
                    DomainEvent::TaskStateUpdated(oath_core::event::TaskStateUpdated {
                        task_id,
                        status: TaskStatus::Completed,
                        version: state.version + 1,
                        changed: vec![oath_core::task::TaskStateField::Status],
                    }),
                )
                .principal(session.principal)
                .session(session.id)
                .task(task_id)
                .build(),
                vec![StateMutation::SetTaskStatus {
                    task_id,
                    status: TaskStatus::Completed,
                    expected_version: state.version,
                }],
            )
            .unwrap();
    }
}

// The recovery hardening acceptance (as restated): a host started over a store
// holding a task's grants, a one-use approval and time-bound grants marks those
// whose time or bound has passed, each by an event of its own on the grant's
// stream with no principal, and keeps an interrupted task's, since that task
// resumes.
#[test]
fn grants_past_their_time_or_bound_are_marked_at_start_and_an_interrupted_tasks_are_kept() {
    use oath_core::capability::{ApprovalResolution, GrantIssuer, GrantLifetime as L, GrantStatus};
    let lab = Lab::new();
    lab.require_approval_to_read();
    let runtime = lab.scripted(&[
        serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                        "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string() }]
        }),
        text("it returns 42"),
    ]);
    let session_id = block_on(runtime.create_session("read the answer")).unwrap();
    let waited =
        block_on(runtime.prompt(session_id, "what does lib.rs return?", Cancellation::new()))
            .unwrap();
    let row = session::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap();
    let session = Session {
        id: session_id,
        principal: row.principal_id,
        agent: row.root_agent_id.unwrap(),
        task: row.current_task_id.unwrap(),
        workspace: lab
            .events(&EventQuery::for_session(session_id))
            .iter()
            .find_map(|e| e.workspace_id)
            .unwrap(),
        last: lab
            .events(&EventQuery::for_session(session_id))
            .last()
            .unwrap()
            .id,
    };
    // The person answers, the turn resumes, and its host stops before the
    // answer is spent: the one-use grant is unspent and its task live.
    let question = oath_store::repository::approval::list_pending(&lab.db.reader().unwrap())
        .unwrap()
        .pop()
        .unwrap();
    oath_execution::ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn Clock>,
    )
    .resolve(
        question.id,
        ApprovalResolution::AllowedOnce,
        oath_core::principal::LOCAL_USER,
    )
    .unwrap();
    let answer = oath_store::repository::grant::list_active(&lab.db.reader().unwrap())
        .unwrap()
        .into_iter()
        .find(|g| matches!(g.issued_by, GrantIssuer::Approval { .. }))
        .expect("the answer's grant")
        .id;
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(waited.turn_id),
                lab.clock.now(),
                DomainEvent::TurnResumed(oath_core::event::TurnResumed {
                    turn_id: waited.turn_id,
                }),
            )
            .session(session_id)
            .build(),
            vec![StateMutation::ResumeTurn {
                turn_id: waited.turn_id,
            }],
        )
        .unwrap();

    let past = lab.clock.now();
    let future = Timestamp::from_unix_nanos(past.unix_nanos() + 3_600_000_000_000).unwrap();
    let delegation = |parent| GrantIssuer::Delegation {
        parent_grant_id: parent,
    };
    let policy = GrantIssuer::Policy {
        rule_id: oath_core::capability::HOST_CONFIGURATION_RULE,
    };
    let lapsed = lab.grant(&session, L::TimeLease, policy, None, Some(past));
    let leased = lab.grant(&session, L::TimeLease, policy, None, Some(future));
    let derived = lab.grant(&session, L::Session, delegation(lapsed), Some(lapsed), None);
    let turns = lab.grant(&session, L::Turn, policy, None, None);
    let tasks = lab.grant(&session, L::Task, delegation(leased), Some(leased), None);

    let (_, recovered) = lab.start(HostKind::Embedded);

    assert_eq!(lab.outcome(waited.turn_id), LoopOutcome::Interrupted);
    assert_eq!(lab.grant_status(lapsed), GrantStatus::Expired);
    assert_eq!(
        lab.grant_status(derived),
        GrantStatus::Invalid,
        "derived from a grant the same sweep expired"
    );
    assert_eq!(lab.grant_status(turns), GrantStatus::Invalid);
    for kept in [leased, tasks, answer] {
        assert_eq!(
            lab.grant_status(kept),
            GrantStatus::Active,
            "{kept}: its time and its task are still running"
        );
    }
    assert_eq!(recovered.counts.grants_expired, 1);
    assert_eq!(recovered.counts.grants_invalidated, 2);
    let marked = lab
        .events(&EventQuery::for_stream(StreamRef::capability(derived)))
        .pop()
        .unwrap();
    assert_eq!(marked.event_type.as_str(), "capability.grant.invalidated");
    assert_eq!(marked.principal_id, None, "no principal at start");
    assert_eq!(marked.causation_id, lab.recovery_started().last().copied());
    match marked.payload {
        DomainEvent::CapabilityGrantInvalidated(invalid) => {
            assert!(invalid.reason.contains("parent"), "{}", invalid.reason);
        }
        other => panic!("{other:?}"),
    }

    // The task ends; the next start marks what was bound to it.
    lab.end_task(&session, session.task);
    let (_, after) = lab.start(HostKind::Embedded);
    assert_eq!(lab.grant_status(tasks), GrantStatus::Invalid);
    assert_eq!(lab.grant_status(answer), GrantStatus::Invalid);
    assert_eq!(lab.grant_status(leased), GrantStatus::Active);
    assert_eq!(after.counts.grants_invalidated, 2);
}

// A session's grant ends with its session.
#[test]
fn a_sessions_grant_is_invalid_once_its_session_has_closed() {
    use oath_core::capability::{GrantIssuer, GrantLifetime, GrantStatus};
    let lab = Lab::new();
    let session = lab.session();
    let runtime = lab.runtime();
    block_on(runtime.close(
        oath_core::principal::LOCAL_USER,
        session.id,
        Cancellation::new(),
    ))
    .unwrap();
    let outlived = lab.grant(
        &session,
        GrantLifetime::Session,
        GrantIssuer::Policy {
            rule_id: oath_core::capability::HOST_CONFIGURATION_RULE,
        },
        None,
        None,
    );
    lab.start(HostKind::Embedded);
    assert_eq!(lab.grant_status(outlived), GrantStatus::Invalid);
}

impl Lab {
    /// A session whose person has spoken `turns` times, each answered.
    fn talked(
        &self,
        turns: usize,
        then: &[serde_json::Value],
    ) -> (InProcessSessionRuntime, Session) {
        let mut script: Vec<serde_json::Value> =
            (0..turns).map(|i| text(&format!("answer {i}"))).collect();
        script.extend(then.iter().cloned());
        let runtime = self.scripted(&script);
        let session_id = block_on(runtime.create_session("look after the answer")).unwrap();
        for i in 0..turns {
            block_on(runtime.prompt(
                session_id,
                &format!("request {i}: check item {i} of the answer"),
                Cancellation::new(),
            ))
            .unwrap();
        }
        let row = session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap();
        let events = self.events(&EventQuery::for_session(session_id));
        let session = Session {
            id: session_id,
            principal: row.principal_id,
            agent: row.root_agent_id.unwrap(),
            task: row.current_task_id.unwrap(),
            workspace: events.iter().find_map(|e| e.workspace_id).unwrap(),
            last: events.last().unwrap().id,
        };
        (runtime, session)
    }

    /// A root turn its host was running when it stopped, with an exec sent
    /// and a read never started, then a host started over it.
    fn interrupt(&self, session: &Session) -> TurnId {
        let turn = self.running_turn(session);
        self.call(
            session,
            turn,
            "exec",
            serde_json::json!({ "program": "touch", "args": ["sent"] }),
            RecoveryStrategy::NonIdempotentAmbiguous,
            Reached::Dispatched(Vec::new()),
        );
        self.call(
            session,
            turn,
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
            RecoveryStrategy::SafeRetry,
            Reached::Requested,
        );
        self.start(HostKind::Embedded);
        turn
    }
}

// Critical-context test: a task its host's death interrupted continues in a new
// turn, triggered by the recovery that interrupted it and told, by a notice the
// host writes at P2, what stopped and what each call came to; the notice is in
// every compilation of that turn and survives its compaction.
#[test]
fn an_interrupted_task_continues_in_a_new_turn_told_what_stopped_through_compaction() {
    let lab = Lab::new();
    let (_, session) = lab.talked(16, &[]);
    let interrupted = lab.interrupt(&session);

    let runtime = lab.scripted(&[text("continued, and checked the sent file")]);
    assert_eq!(
        runtime.continuable_sessions().unwrap(),
        vec![session.id],
        "an embedded command leaves it, and a daemon would continue it"
    );
    let outcome = block_on(runtime.resume(session.id, Cancellation::new())).unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_ne!(outcome.turn_id, interrupted);

    let completed = lab
        .events(&EventQuery::for_stream(StreamRef::system()))
        .into_iter()
        .rfind(|e| e.event_type.as_str() == "recovery.completed")
        .unwrap();
    assert_eq!(
        lab.turn(outcome.turn_id).trigger_event_id,
        completed.id,
        "triggered by the recovery that interrupted the task"
    );

    let manifests =
        inference::list_manifests_for_turn(&lab.db.reader().unwrap(), outcome.turn_id).unwrap();
    assert!(!manifests.is_empty());
    let source = format!("task:{}/interruption", session.task);
    for manifest in &manifests {
        let notice = manifest
            .selected_fragments
            .iter()
            .find(|f| f.source_ref == source)
            .expect("the notice is in every compilation of the turn");
        assert_eq!(
            notice.priority,
            Some(oath_core::context::ContextPriority::Anchors)
        );
        assert!(
            notice.priority.unwrap().is_mandatory(),
            "no budget drops it"
        );
    }
    assert!(
        manifests.iter().any(|m| m
            .selected_fragments
            .iter()
            .any(|f| f.kind == oath_core::context::FragmentKind::Checkpoint)),
        "the turn's context was compacted, and the notice survived it"
    );

    // What the notice says, built from the records.
    let events = lab.events(&EventQuery::for_session(session.id));
    let run = oath_runtime::interruption::interrupted_run(&events, session.task);
    assert!(
        run.is_empty(),
        "the continuing turn ended, so the run is over"
    );
    let before: Vec<_> = events
        .iter()
        .take_while(|e| e.turn_id != Some(outcome.turn_id))
        .cloned()
        .collect();
    let run = oath_runtime::interruption::interrupted_run(&before, session.task);
    let notice = oath_runtime::interruption::notice(
        &lab.db,
        lab.artifacts.as_ref(),
        &before,
        session.task,
        &run,
    )
    .unwrap()
    .unwrap();
    let words = &notice.renderings[0].text;
    assert!(
        words.contains("Your previous turn on this task was interrupted"),
        "{words}"
    );
    assert!(words.contains("exec (touch sent): UNKNOWN"), "{words}");
    assert!(
        words.contains("could not confirm the result, so it did not retry it"),
        "{words}"
    );
    assert!(
        words.contains("inspect.file (src/lib.rs): CANCELLED"),
        "{words}"
    );

    // Once continued, it is not continued again.
    assert!(runtime.continuable_sessions().unwrap().is_empty());
}

// The notice names each call by its target, read back from the artifact its
// arguments were held in when too large to be inline, as a long patch's are.
#[test]
fn the_notice_names_a_call_whose_arguments_were_held_apart_by_its_target() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    let turn = lab.running_turn(&session);
    let long = "x".repeat(oath_core::event::MAX_INLINE_CONTENT_BYTES + 1);
    lab.call(
        &session,
        turn,
        "inspect.file",
        serde_json::json!({ "path": "src/long.rs", "pad": long }),
        RecoveryStrategy::SafeRetry,
        Reached::Requested,
    );
    lab.start(HostKind::Embedded);
    let events = lab.events(&EventQuery::for_session(session.id));
    assert!(events.iter().any(|e| matches!(&e.payload,
        DomainEvent::ToolCallRequested(requested)
            if matches!(requested.arguments, ContentRef::Artifact { .. }))));
    let run = oath_runtime::interruption::interrupted_run(&events, session.task);
    let notice = oath_runtime::interruption::notice(
        &lab.db,
        lab.artifacts.as_ref(),
        &events,
        session.task,
        &run,
    )
    .unwrap()
    .unwrap();
    let words = &notice.renderings[0].text;
    assert!(
        words.contains("inspect.file (src/long.rs): CANCELLED"),
        "{words}"
    );
}

// A call whose path the model made longer than an event holds, with no `/` in
// it, is settled at the next start like any other: the reason recovery records
// names its target within the target's bound, so neither that start nor any
// later one is refused.
#[test]
fn a_call_naming_a_path_longer_than_an_event_holds_is_settled_at_the_next_start() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    let turn = lab.running_turn(&session);
    let named = "A".repeat(70_000);
    let (operation_id, _) = lab.call(
        &session,
        turn,
        "inspect.file",
        serde_json::json!({ "path": named }),
        RecoveryStrategy::SafeRetry,
        Reached::Requested,
    );
    lab.start(HostKind::Embedded);
    assert_eq!(
        lab.operation(operation_id).status,
        OperationStatus::Cancelled
    );
    match &lab.settled_by(operation_id).payload {
        DomainEvent::OperationCancelled(cancelled) => {
            assert!(cancelled.reason.len() < 1024, "{}", cancelled.reason.len());
            assert!(
                cancelled.reason.contains("inspect.file (…AAA"),
                "{}",
                cancelled.reason
            );
        }
        other => panic!("{other:?}"),
    }
    // Settled once: a later start finds nothing to settle.
    let (_, again) = lab.start(HostKind::Embedded);
    assert_eq!(again.completed, None);
}

// A task whose turns have been interrupted three times in a row is not
// continued by a daemon again, so a turn that kills its host cannot make every
// start kill it again; a person's `session resume` continues it.
#[test]
fn a_task_interrupted_three_times_in_a_row_waits_for_a_person() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    for in_a_row in 1..=3 {
        lab.interrupt(&session);
        let runtime = lab.runtime();
        let interruption = runtime.interruption(session.id).unwrap().unwrap();
        assert_eq!(interruption.in_a_row, in_a_row);
        assert_eq!(
            runtime.continuable_sessions().unwrap().is_empty(),
            in_a_row >= oath_runtime::interruption::AUTOMATIC_LIMIT,
            "after {in_a_row}"
        );
    }
    let runtime = lab.scripted(&[text("continued at the person's asking")]);
    let outcome = block_on(runtime.resume(session.id, Cancellation::new())).unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("continued at the person's asking")
    );
    assert!(runtime.interruption(session.id).unwrap().is_none());
}

// A person who speaks before the task is continued starts a turn that is told
// too, since nothing else would tell it.
#[test]
fn a_turn_a_person_starts_after_an_interruption_is_told_what_stopped() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    lab.interrupt(&session);
    let runtime = lab.scripted(&[text("noted")]);
    let outcome =
        block_on(runtime.prompt(session.id, "where were we?", Cancellation::new())).unwrap();
    let source = format!("task:{}/interruption", session.task);
    let manifests =
        inference::list_manifests_for_turn(&lab.db.reader().unwrap(), outcome.turn_id).unwrap();
    assert!(
        manifests[0]
            .selected_fragments
            .iter()
            .any(|f| f.source_ref == source)
    );
    assert!(
        runtime.interruption(session.id).unwrap().is_none(),
        "and once that turn ends, nothing is left to continue"
    );
}

// A person sees what the host could not confirm, its call named by its tool and
// target, and settles it as having happened or not; the record keeps that it
// was UNKNOWN, a settled one leaves the list, and nothing else settles one.
#[test]
fn a_person_sees_an_unknown_operation_and_settles_it_and_no_one_else_does() {
    use oath_core::operation::OperationResolution;
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    let turn = lab.interrupt(&session);
    let events = oath_store::SqliteEventStore::from_writer(&lab.writer);

    let listed =
        oath_runtime::inspect::unknown_operations(&lab.db, &events, lab.artifacts.as_ref(), None)
            .unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    let unknown = &listed[0];
    assert_eq!(unknown.session_id, Some(session.id));
    assert_eq!(unknown.tool.as_deref(), Some("exec"));
    assert_eq!(unknown.target.as_deref(), Some("touch sent"));
    assert!(unknown.started_at.is_some());
    assert!(
        unknown
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("did not retry it"))
    );
    assert_eq!(
        oath_runtime::inspect::unknown_operations(
            &lab.db,
            &events,
            lab.artifacts.as_ref(),
            Some(oath_core::ids::SessionId::generate())
        )
        .unwrap(),
        Vec::new(),
        "another session's list holds none of it"
    );

    let authority = oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone(),
    );
    let someone_else = oath_core::ids::PrincipalId::generate();
    assert!(matches!(
        authority.resolve_operation(
            someone_else,
            unknown.operation_id,
            OperationResolution::Happened
        ),
        Err(oath_runtime::RuntimeError::Refused(_))
    ));
    // The read the same interruption cancelled is not anyone's to settle.
    let cancelled = lab
        .events(&EventQuery::for_stream(StreamRef::turn(turn)))
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "inspect.file" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    assert!(matches!(
        authority.resolve_operation(session.principal, cancelled, OperationResolution::Happened),
        Err(oath_runtime::RuntimeError::Refused(_))
    ));

    let status = authority
        .resolve_operation(
            session.principal,
            unknown.operation_id,
            OperationResolution::DidNotHappen,
        )
        .unwrap();
    assert_eq!(status, OperationStatus::Failed);
    let settled = lab.operation(unknown.operation_id);
    assert_eq!(settled.status, OperationStatus::Failed);
    assert_eq!(settled.resolution, Some(OperationResolution::DidNotHappen));
    assert_eq!(settled.resolved_by, Some(session.principal));
    assert!(
        settled.resolved_at.is_some(),
        "the record keeps that it was UNKNOWN"
    );
    let resolved = lab
        .events(&EventQuery::for_stream(StreamRef::operation(
            unknown.operation_id,
        )))
        .pop()
        .unwrap();
    assert_eq!(resolved.event_type.as_str(), "operation.resolved");
    assert_eq!(
        resolved.principal_id,
        Some(session.principal),
        "the person's act"
    );
    assert_eq!(resolved.session_id, Some(session.id));
    assert!(
        oath_runtime::inspect::unknown_operations(&lab.db, &events, lab.artifacts.as_ref(), None)
            .unwrap()
            .is_empty(),
        "a resolved operation leaves the list"
    );
    assert!(
        matches!(
            authority.resolve_operation(
                session.principal,
                unknown.operation_id,
                OperationResolution::Happened
            ),
            Err(oath_runtime::RuntimeError::Refused(_))
        ),
        "settled once, it is settled"
    );
    assert!(matches!(
        authority.resolve_operation(
            session.principal,
            oath_core::ids::OperationId::generate(),
            OperationResolution::Happened
        ),
        Err(oath_runtime::RuntimeError::NotFound(_))
    ));
}

impl Lab {
    /// A process's own grant, minted by a policy rule for `operation` and
    /// `process`, as the broker mints one for a process's request.
    fn process_grant(
        &self,
        session: &Session,
        operation: OperationId,
        process: oath_core::ids::ProcessId,
    ) -> oath_core::ids::GrantId {
        let grant = oath_core::capability::CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id: session.principal,
            subject: oath_core::capability::GrantSubject::Process(process),
            capability: "network.connect".parse().unwrap(),
            resource_scope: oath_core::capability::ResourceScope::Network {
                destinations: vec!["crates.io:443".parse().unwrap()],
            },
            constraints: oath_core::capability::GrantConstraints::default(),
            issued_by: oath_core::capability::GrantIssuer::Policy {
                rule_id: self.writer.ids().next(),
            },
            reason: "held by a process, minted under a person's standing answer".to_owned(),
            parent_grant_id: None,
            lifetime: oath_core::capability::GrantLifetime::Operation,
            delegation_policy: oath_core::capability::DelegationPolicy::default(),
            created_at: self.clock.now(),
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: Some(operation),
            status: oath_core::capability::GrantStatus::Active,
        };
        let id = grant.id;
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::capability(id),
                    self.clock.now(),
                    DomainEvent::CapabilityGrantIssued(
                        oath_core::event::CapabilityGrantIssued::from(&grant),
                    ),
                )
                .principal(session.principal)
                .build(),
                vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
            )
            .unwrap();
        id
    }

    /// `process`, registered running for `operation`, or for none, as the
    /// supervisor registers one.
    fn running_process(
        &self,
        session: &Session,
        operation: Option<OperationId>,
        process: oath_core::ids::ProcessId,
    ) {
        let spec = oath_execution::sandbox::derive_spec(
            oath_execution::WorkspaceAccess::Hidden,
            false,
            &oath_execution::sandbox::SystemLayout::discover(),
        );
        let sandbox = oath_core::sandbox::Sandbox {
            id: self.writer.ids().next(),
            backend: oath_core::sandbox::SandboxBackendKind::Bubblewrap,
            workspace_id: Some(session.workspace),
            task_id: Some(session.task),
            plugin_instance_id: None,
            spec_digest: oath_store::artifact::content_digest(&spec.canonical_bytes()),
            spec,
            status: oath_core::sandbox::SandboxStatus::Active,
            created_at: self.clock.now(),
            ended_at: None,
        };
        let process = oath_core::process::Process {
            id: process,
            owner_agent_id: Some(session.agent),
            task_id: Some(session.task),
            workspace_id: Some(session.workspace),
            plugin_instance_id: None,
            sandbox_id: sandbox.id,
            operation_id: operation,
            command: oath_core::process::CommandLine {
                program: "cargo".into(),
                args: vec!["fetch".into()],
            },
            lifecycle_class: oath_core::process::ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status: oath_core::process::ProcessStatus::Running,
            started_at: self.clock.now(),
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
            limit_reached: None,
            by_person: false,
            applied_syscall_filter: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    operation.map_or(StreamRef::task(session.task), StreamRef::operation),
                    self.clock.now(),
                    DomainEvent::ProcessStarted(oath_core::event::ProcessStarted {
                        applied_syscall_filter: None,
                        process_id: process.id,
                        sandbox_id: sandbox.id,
                        backend: sandbox.backend,
                        spec_digest: sandbox.spec_digest.clone(),
                        command: process.command.clone(),
                        lifecycle_class: process.lifecycle_class,
                        operation_id: operation,
                    }),
                )
                .principal(session.principal)
                .session(session.id)
                .build(),
                vec![
                    StateMutation::InsertSandbox(Box::new(sandbox)),
                    StateMutation::InsertProcess(Box::new(process)),
                ],
            )
            .unwrap();
    }

    /// Settle `operation` `COMPLETED`, as its call's outcome does.
    fn complete(&self, session: &Session, operation: OperationId) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::operation(operation),
                    self.clock.now(),
                    DomainEvent::OperationCompleted(oath_core::event::OperationCompleted {
                        operation_id: operation,
                        observation: ContentRef::inline("done").unwrap(),
                        sources: Vec::new(),
                        evidence_authority: None,
                    }),
                )
                .principal(session.principal)
                .session(session.id)
                .build(),
                vec![StateMutation::SetOperationStatus {
                    operation_id: operation,
                    status: OperationStatus::Completed,
                    error: None,
                }],
            )
            .unwrap();
    }
}

// A process's own grant, minted by a policy rule, names
// no approval and no skill invocation; the sweep finds it by the operation it
// was minted for, which it names in `held_for_operation_id`, and by its
// process. It lasts while either runs, a `process.start`'s process outliving
// its completed operation, and is ended once both are over: one whose process
// the sandbox refused, so it never ran, once its operation settles; one whose
// process ran, once that ends. A host's start ends them as its sweep does.
#[test]
fn a_process_grant_a_policy_rule_minted_is_found_and_ended_by_the_sweep_once_its_operation_and_process_are_over()
 {
    use oath_core::capability::GrantStatus;
    use oath_runtime::grant_sweep;
    let lab = Lab::new();
    let session = lab.session();
    let turn = lab.running_turn(&session);
    let judged = |grant| {
        grant_sweep::judge(&lab.db, lab.clock.now())
            .unwrap()
            .into_iter()
            .any(|j| j.grant.id == grant)
    };

    // A process never registered: live while its operation is, ended once
    // the operation settles.
    let (refused, _) = lab.call(
        &session,
        turn,
        "exec",
        serde_json::json!({"argv": ["cargo", "fetch"]}),
        RecoveryStrategy::ReconcileSupervisor,
        Reached::Authorized,
    );
    let never_ran = lab.process_grant(&session, refused, lab.writer.ids().next());
    assert!(!judged(never_ran), "its operation still runs");
    lab.complete(&session, refused);
    assert!(
        judged(never_ran),
        "its operation settled and no process ran"
    );

    // A process that outlives its operation: live while it runs.
    let (started, _) = lab.call(
        &session,
        turn,
        "process.start",
        serde_json::json!({"argv": ["cargo", "fetch"]}),
        RecoveryStrategy::ReconcileSupervisor,
        Reached::Started,
    );
    let process: oath_core::ids::ProcessId = lab.writer.ids().next();
    lab.running_process(&session, Some(started), process);
    let running = lab.process_grant(&session, started, process);
    lab.complete(&session, started);
    assert!(
        !judged(running),
        "its process still runs though its operation completed"
    );

    // The session's own sweep, at a turn's end, finds both through the
    // operation's task, the one whose process never registered included.
    let swept =
        grant_sweep::sweep_session(&lab.db, &lab.writer, lab.clock.as_ref(), session.id, None)
            .unwrap();
    assert_eq!(swept.invalidated, 1);
    assert_eq!(lab.grant_status(never_ran), GrantStatus::Invalid);
    assert_eq!(lab.grant_status(running), GrantStatus::Active);
    let marked = lab
        .events(&EventQuery::for_stream(StreamRef::capability(never_ran)))
        .pop()
        .unwrap();
    match marked.payload {
        DomainEvent::CapabilityGrantInvalidated(invalid) => {
            assert!(invalid.reason.contains("process"), "{}", invalid.reason);
        }
        other => panic!("{other:?}"),
    }

    // A host's start: its recovery records the process `LOST`, and its
    // sweep ends the grant.
    let (_, recovered) = lab.start(HostKind::Embedded);
    assert_eq!(lab.grant_status(running), GrantStatus::Invalid);
    assert!(recovered.counts.grants_invalidated >= 1);
}

// A host's start removes a runtime and a skill's environment the host set aside
// when it made one again, linked to `uv`'s cache, and a copy a dead process
// left half made; an environment in use stays, and nothing is recorded.
#[test]
fn a_hosts_start_removes_what_an_environment_made_again_set_aside() {
    let lab = Lab::new();
    let roots = [
        lab.dir.path().join("python"),
        lab.dir.path().join("extensions/environments"),
    ];
    for root in &roots {
        std::fs::create_dir_all(root.join(".retired-10-99-0/site")).unwrap();
        std::fs::write(root.join(".retired-10-99-0/site/old.py"), "").unwrap();
        std::fs::create_dir_all(root.join(".remaking-999999999-5-0/site")).unwrap();
        std::fs::create_dir_all(root.join("in-use/site")).unwrap();
    }
    let (_, recovered) = lab.start(HostKind::Embedded);
    for root in &roots {
        assert!(
            !root.join(".retired-10-99-0").exists(),
            "{}",
            root.display()
        );
        assert!(
            !root.join(".remaking-999999999-5-0").exists(),
            "{}",
            root.display()
        );
        assert!(root.join("in-use/site").is_dir(), "{}", root.display());
    }
    let _ = recovered;
}

// ── A stale task waits ──

impl Lab {
    /// Start a host as `kind` after one whose `host.lock` record last beat
    /// at `heartbeat`, as a daemon or a command that took the lock reads it.
    fn start_after(
        &self,
        kind: HostKind,
        heartbeat: Option<Timestamp>,
    ) -> (InProcessSessionRuntime, Recovered) {
        let mut recovery = HostRecovery::begin_after(
            kind,
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            heartbeat.map(oath_runtime::recovery::PreviousHost::BeatAt),
            |_| Ok(()),
        )
        .unwrap();
        recovery.before_runtime(self.dir.path(), &self.cas).unwrap();
        let runtime = self.runtime();
        let recovered = recovery.finish(&runtime).unwrap();
        (runtime, recovered)
    }

    /// A root turn its host was running when it died, with an exec sent,
    /// not yet recovered.
    fn left_running(&self, session: &Session) -> TurnId {
        let turn = self.running_turn(session);
        self.call(
            session,
            turn,
            "exec",
            serde_json::json!({ "program": "touch", "args": ["sent"] }),
            RecoveryStrategy::NonIdempotentAmbiguous,
            Reached::Dispatched(Vec::new()),
        );
        turn
    }

    /// When the store's latest event was committed.
    fn latest_event_at(&self) -> Timestamp {
        self.events(&EventQuery::default())
            .last()
            .unwrap()
            .recorded_at
    }

    /// The ending `turn_id`'s `turn.completed` recorded.
    fn ending(&self, turn_id: TurnId) -> oath_core::session::TurnEnding {
        self.events(&EventQuery::for_stream(StreamRef::turn(turn_id)))
            .into_iter()
            .find_map(|e| match e.payload {
                DomainEvent::TurnCompleted(done) => done.ending,
                _ => None,
            })
            .expect("the turn ended saying why")
    }

    /// The latest `recovery.started`'s record of the host before it.
    fn previous_host_last_alive_at(&self) -> Option<Timestamp> {
        self.events(&EventQuery::for_stream(StreamRef::system()))
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                DomainEvent::RecoveryStarted(started) => Some(started.previous_host_last_alive_at),
                _ => None,
            })
            .expect("a recovery was recorded")
    }

    /// Every `task.continuation.held` of `session`, with its envelope.
    fn holds(&self, session: SessionId) -> Vec<EventEnvelope> {
        self.events(&EventQuery::for_session(session))
            .into_iter()
            .filter(|e| matches!(e.payload, DomainEvent::TaskContinuationHeld(_)))
            .collect()
    }

    fn held_now(&self, session: SessionId) -> Option<oath_core::event::TaskContinuationHeld> {
        oath_runtime::interruption::held_now(
            &self.db,
            &oath_store::SqliteEventStore::from_writer(&self.writer),
            session,
        )
        .unwrap()
    }
}

fn hold_of(event: &EventEnvelope) -> &oath_core::event::TaskContinuationHeld {
    match &event.payload {
        DomainEvent::TaskContinuationHeld(held) => held,
        other => panic!("{other:?}"),
    }
}

// The recovery that interrupts a dead host's turn keeps that host's last sign
// of life, the later of the heartbeat its `host.lock` record held and the
// latest event before the recovery, on `recovery.started` and on the turn's
// ending; a host that left no heartbeat is judged by its latest event alone.
#[test]
fn a_recovery_keeps_the_dead_hosts_last_sign_of_life_the_later_of_its_heartbeat_and_latest_event() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);

    // A heartbeat after the host's latest event: it was alive, and idle.
    let beaten = lab.left_running(&session);
    let heartbeat =
        Timestamp::from_unix_nanos(lab.latest_event_at().unix_nanos() + 30_000_000_000).unwrap();
    lab.clock.advance(std::time::Duration::from_secs(600));
    lab.start_after(HostKind::Daemon, Some(heartbeat));
    let ending = lab.ending(beaten);
    assert_eq!(ending.host_last_alive_at, Some(heartbeat));
    assert_eq!(ending.detail, oath_runtime::recovery::INTERRUPTED_DETAIL);
    assert_eq!(lab.previous_host_last_alive_at(), Some(heartbeat));

    // A heartbeat before its latest event: the event is the later sign.
    let busy = lab.left_running(&session);
    let latest = lab.latest_event_at();
    let stale = Timestamp::from_unix_nanos(latest.unix_nanos() - 300_000_000_000).unwrap();
    lab.clock.advance(std::time::Duration::from_secs(600));
    lab.start_after(HostKind::Daemon, Some(stale));
    assert_eq!(lab.ending(busy).host_last_alive_at, Some(latest));
    assert_eq!(lab.previous_host_last_alive_at(), Some(latest));

    // No heartbeat, a host older than the record: its latest event alone,
    // an embedded command's recovery as a daemon's.
    let unbeaten = lab.left_running(&session);
    let latest = lab.latest_event_at();
    lab.clock.advance(std::time::Duration::from_secs(600));
    lab.start_after(HostKind::Embedded, None);
    assert_eq!(lab.ending(unbeaten).host_last_alive_at, Some(latest));
    assert_eq!(lab.previous_host_last_alive_at(), Some(latest));
}

// A recovery hands its host the dead host's last sign of life before it writes
// anything of its own, to keep in its lock's record; a host that then fails
// before its recovery recorded that time on the turn leaves its own events in
// the store, and the next recovery, given the time kept, measures from it and
// not from the failed host's `recovery.started`.
#[test]
fn a_recovery_after_one_that_failed_measures_from_the_time_kept_not_the_failed_hosts_events() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    let turn = lab.left_running(&session);
    let died = lab.latest_event_at();

    lab.clock
        .advance(std::time::Duration::from_secs(3 * 60 * 60));
    let kept = std::cell::Cell::new(None);
    let head_at_keep = std::cell::Cell::new(None);
    let failed = HostRecovery::begin_after(
        HostKind::Daemon,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        Some(oath_runtime::recovery::PreviousHost::BeatAt(died)),
        |alive_at| {
            kept.set(Some(alive_at));
            head_at_keep.set(Some(lab.latest_event_at()));
            Ok(())
        },
    )
    .unwrap();
    // The host fails before its recovery reaches the turn.
    drop(failed);
    assert_eq!(kept.get(), Some(Some(died)), "handed over before writing");
    assert_eq!(head_at_keep.get(), Some(died), "nothing of its own yet");
    assert!(
        lab.latest_event_at() > died,
        "its recovery.started is there"
    );
    assert_eq!(lab.previous_host_last_alive_at(), Some(died));

    lab.clock.advance(std::time::Duration::from_secs(10 * 60));
    let mut recovery = HostRecovery::begin_after(
        HostKind::Daemon,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        Some(oath_runtime::recovery::PreviousHost::KnownAliveAt(died)),
        |_| Ok(()),
    )
    .unwrap();
    recovery.before_runtime(lab.dir.path(), &lab.cas).unwrap();
    let daemon = lab.runtime();
    recovery.finish(&daemon).unwrap();
    assert_eq!(lab.ending(turn).host_last_alive_at, Some(died));
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 1, "{holds:?}");
    assert_eq!(
        hold_of(&holds[0]).reason,
        oath_core::session::ContinuationHeldReason::DownTooLong
    );
}

// A recovery that finds no turn a dead host left running interrupts nothing,
// and records no host's last sign of life.
#[test]
fn a_recovery_that_finds_nothing_running_records_no_last_sign_of_life() {
    let lab = Lab::new();
    let (_, _session) = lab.talked(1, &[]);
    lab.start_after(HostKind::Daemon, Some(lab.clock.now()));
    assert_eq!(lab.previous_host_last_alive_at(), None);
}

// A host dies; an in-process command recovers the store an hour later,
// overwriting the lock's record; a daemon started a minute after that holds the
// task `DOWN_TOO_LONG`, measured from the dead host's recorded last sign of
// life and not from the in-process recovery, records the hold once however
// often it starts, and the person's resume continues it.
#[test]
fn a_task_whose_host_was_down_an_hour_waits_measured_from_the_dead_hosts_last_sign_of_life() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    let turn = lab.left_running(&session);
    let died = lab.latest_event_at();

    lab.clock.advance(std::time::Duration::from_secs(60 * 60));
    // An in-process command continues nothing, and asks nothing of the
    // rule.
    lab.start_after(HostKind::Embedded, Some(died));
    assert_eq!(lab.ending(turn).host_last_alive_at, Some(died));

    lab.clock.advance(std::time::Duration::from_secs(60));
    let daemon = lab.runtime();
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 1, "{holds:?}");
    let held = hold_of(&holds[0]);
    assert_eq!(
        held.reason,
        oath_core::session::ContinuationHeldReason::DownTooLong
    );
    assert_eq!(held.turn_id, turn);
    assert_eq!(held.task_id, session.task);
    assert_eq!(held.in_a_row, 1);
    let down = held.down_seconds.expect("its time down was measured");
    assert!((3660..3720).contains(&down), "{down}");
    assert_eq!(holds[0].stream, StreamRef::session(session.id));
    assert_eq!(holds[0].principal_id, None, "the host's act, no person's");
    let interrupted_by = lab
        .events(&EventQuery::for_stream(StreamRef::turn(turn)))
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::TurnCompleted(_)))
        .unwrap();
    assert_eq!(holds[0].causation_id, Some(interrupted_by.id));
    assert_eq!(lab.held_now(session.id).as_ref(), Some(held));

    // Held once, however many daemons start while it waits.
    lab.clock.advance(std::time::Duration::from_secs(60));
    assert!(lab.runtime().continuable_sessions().unwrap().is_empty());
    assert_eq!(lab.holds(session.id).len(), 1);

    // The person's resume continues it, and it is held no longer.
    let resumed = lab.scripted(&[text("continued at the person's asking")]);
    let outcome = block_on(resumed.resume(session.id, Cancellation::new())).unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(lab.held_now(session.id), None);

    // Interrupted again and stale again, it is held again: once for each
    // interrupted turn, not once for the task.
    let again = lab.left_running(&session);
    let died = lab.latest_event_at();
    lab.clock
        .advance(std::time::Duration::from_secs(2 * 60 * 60));
    lab.start_after(HostKind::Embedded, Some(died));
    assert!(lab.runtime().continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 2, "{holds:?}");
    assert_eq!(hold_of(&holds[1]).turn_id, again);
    assert_eq!(
        lab.held_now(session.id).map(|held| held.turn_id),
        Some(again)
    );
}

// A held task's session that its person paused is not shown held: what it waits
// on is the person's resume of the session.
#[test]
fn a_held_task_of_a_paused_session_is_not_shown_held() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    lab.left_running(&session);
    let died = lab.latest_event_at();
    lab.clock
        .advance(std::time::Duration::from_secs(2 * 60 * 60));
    let (daemon, _) = lab.start_after(HostKind::Daemon, Some(died));
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    assert!(lab.held_now(session.id).is_some());
    daemon.pause(session.principal, session.id).unwrap();
    assert_eq!(lab.held_now(session.id), None);
}

// A daemon starting less than an hour after the host's last sign of life
// continues the task by itself, and holds nothing.
#[test]
fn a_task_whose_host_was_down_under_an_hour_is_continued_by_itself() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    lab.left_running(&session);
    let died = lab.latest_event_at();
    lab.clock.advance(std::time::Duration::from_secs(59 * 60));
    let (daemon, _) = lab.start_after(HostKind::Daemon, Some(died));
    assert_eq!(daemon.continuable_sessions().unwrap(), vec![session.id]);
    assert!(lab.holds(session.id).is_empty());
    assert_eq!(lab.held_now(session.id), None);
}

// A turn interrupted by a host older than the record, its time never kept, is
// held as down too long with its time unknown: the reading that waits.
#[test]
fn a_task_whose_interruption_kept_no_time_waits_its_time_down_unknown() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    let turn = lab.running_turn(&session);
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn),
                lab.clock.now(),
                DomainEvent::TurnCompleted(oath_core::event::TurnCompleted::plain(
                    turn,
                    LoopOutcome::Interrupted,
                )),
            )
            .principal(session.principal)
            .session(session.id)
            .task(session.task)
            .agent(session.agent)
            .build(),
            vec![StateMutation::CompleteTurn {
                turn_id: turn,
                status: TurnStatus::Failed,
            }],
        )
        .unwrap();
    assert!(lab.runtime().continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 1);
    assert_eq!(
        hold_of(&holds[0]).reason,
        oath_core::session::ContinuationHeldReason::DownTooLong
    );
    assert_eq!(hold_of(&holds[0]).down_seconds, None);
}

// The three-in-a-row case, which told no one before, records its hold,
// `INTERRUPTED_REPEATEDLY`, with the count and the time down, though its host
// was down a moment.
#[test]
fn a_task_interrupted_three_times_in_a_row_records_why_it_waits() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    for _ in 0..3 {
        lab.interrupt(&session);
    }
    assert!(lab.runtime().continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 1);
    let held = hold_of(&holds[0]);
    assert_eq!(
        held.reason,
        oath_core::session::ContinuationHeldReason::InterruptedRepeatedly
    );
    assert_eq!(held.in_a_row, 3);
    assert!(held.down_seconds.is_some_and(|down| down < 60), "{held:?}");
    assert_eq!(lab.held_now(session.id).as_ref(), Some(held));
}

impl Lab {
    /// Record, as `oath restore` does on the store it puts in place, a
    /// restore of the backup taken at `taken_at`, recorded by this lab's
    /// clock wherever it reads now.
    fn restored(&self, taken_at: Timestamp) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::StoreRestored(oath_core::event::StoreRestored::new(
                        taken_at, "0.4.10", 45, false,
                    )),
                )
                .build(),
                Vec::new(),
            )
            .unwrap();
    }
}

// A turn a host left running, the store then restored, recorded by a clock that
// reads before the turn began, and a daemon started within a minute of the
// host's last sign of life: the turn is interrupted by its recovery and its
// task held `RESTORED`, naming the backup's time, though the hour and the count
// would continue it; the person's resume continues it, and it is held no
// longer.
#[test]
fn a_task_restored_mid_turn_is_held_by_the_ledgers_order_though_the_clock_went_back() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    lab.clock
        .advance(std::time::Duration::from_secs(3 * 24 * 60 * 60));
    let turn = lab.left_running(&session);
    let died = lab.latest_event_at();
    // The restoring machine's clock is days behind the turn's.
    lab.clock.reset();
    let taken = Timestamp::from_unix_nanos(died.unix_nanos() - 30_000_000_000).unwrap();
    lab.restored(taken);
    assert!(
        lab.latest_event_at() < died,
        "recorded before the turn by its clock"
    );
    lab.clock
        .advance(std::time::Duration::from_secs(3 * 24 * 60 * 60 + 20));

    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert_eq!(
        lab.ending(turn).detail,
        oath_runtime::recovery::INTERRUPTED_DETAIL
    );
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 1, "{holds:?}");
    let held = hold_of(&holds[0]);
    assert_eq!(
        held.reason,
        oath_core::session::ContinuationHeldReason::Restored
    );
    assert_eq!(held.backup_taken_at, Some(taken));
    assert_eq!(held.turn_id, turn);
    assert_eq!(lab.held_now(session.id).as_ref(), Some(held));

    let resumed = lab.scripted(&[text("continued at the person's asking")]);
    let outcome = block_on(resumed.resume(session.id, Cancellation::new())).unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(lab.held_now(session.id), None);
}

// A turn begun after the restore follows the ordinary rule, whatever the clocks
// said: the restore recorded by a clock days ahead of the turn's, the turn left
// running by a host that died, and a daemon a few minutes later continues the
// task by itself, holding nothing.
#[test]
fn a_turn_begun_after_a_restore_is_continued_by_itself_though_the_clock_was_ahead() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    lab.clock
        .advance(std::time::Duration::from_secs(10 * 24 * 60 * 60));
    lab.restored(Timestamp::UNIX_EPOCH);
    let restored_at = lab.latest_event_at();
    lab.clock.reset();
    lab.clock.advance(std::time::Duration::from_secs(60));
    lab.left_running(&session);
    assert!(
        lab.latest_event_at() < restored_at,
        "begun before it by its clock"
    );
    let died = lab.latest_event_at();
    lab.clock.advance(std::time::Duration::from_secs(5 * 60));
    let (daemon, _) = lab.start_after(HostKind::Daemon, Some(died));
    assert_eq!(daemon.continuable_sessions().unwrap(), vec![session.id]);
    assert!(lab.holds(session.id).is_empty());
}

// A task interrupted before the backup, its host down a moment, is held
// `RESTORED` once the store is restored, the latest restore deciding though an
// earlier one preceded the whole session; and a recovery after a restore, the
// record of the host before cut, judges the host that ran a restored turn by
// the backup's latest event, never by the restore's own record.
#[test]
fn an_interrupted_task_is_held_after_a_restore_and_the_restore_is_no_sign_of_life() {
    let lab = Lab::new();
    lab.restored(Timestamp::UNIX_EPOCH);
    let (_, session) = lab.talked(1, &[]);
    let turn = lab.interrupt(&session);
    lab.clock.advance(std::time::Duration::from_secs(10));
    lab.restored(lab.clock.now());
    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 1, "{holds:?}");
    assert_eq!(hold_of(&holds[0]).turn_id, turn);
    assert_eq!(
        hold_of(&holds[0]).reason,
        oath_core::session::ContinuationHeldReason::Restored
    );

    let other = Lab::new();
    let (_, session) = other.talked(1, &[]);
    let running = other.left_running(&session);
    let latest = other.latest_event_at();
    other
        .clock
        .advance(std::time::Duration::from_secs(2 * 60 * 60));
    other.restored(latest);
    other.clock.advance(std::time::Duration::from_secs(60));
    other.start_after(HostKind::Daemon, None);
    assert_eq!(other.previous_host_last_alive_at(), Some(latest));
    assert_eq!(other.ending(running).host_last_alive_at, Some(latest));
}

// ── A restored store's waiting turns held ──

impl Lab {
    /// A host over this lab's store driven by `turns`, whose model also
    /// answers in a structured form, as a child delivering its result does.
    fn structured(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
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

    fn desk(&self) -> oath_execution::ApprovalDesk {
        oath_execution::ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
    }

    /// The pending approvals of `session`.
    fn pending(&self, session: SessionId) -> Vec<oath_core::capability::ApprovalRequest> {
        oath_store::repository::approval::list_pending_for_session(
            &self.db.reader().unwrap(),
            session,
        )
        .unwrap()
    }

    /// How many model calls the store records.
    fn model_calls(&self) -> usize {
        self.events(&EventQuery::default())
            .iter()
            .filter(|e| matches!(e.payload, DomainEvent::InferenceInvocationStarted(_)))
            .count()
    }

    /// Why each call of `tool` in `session` ended, by its cancellation.
    fn cancelled(&self, session: SessionId, tool: &str) -> Vec<String> {
        let events = self.events(&EventQuery::for_session(session));
        let operations: Vec<OperationId> = events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .collect();
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::OperationCancelled(c) if operations.contains(&c.operation_id) => {
                    Some(c.reason.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// A start's recovery over a restored store holding `turn` waiting has
    /// ended it for its person: `INTERRUPTED`, saying the store was
    /// restored, and `daemon`, which resumes and continues nothing of it,
    /// holds its task `RESTORED` once, naming the backup taken at `taken`,
    /// which the listing, the snapshot and `oath status` read back; no
    /// model is called.
    fn assert_held_restored(
        &self,
        daemon: &InProcessSessionRuntime,
        session: SessionId,
        turn: TurnId,
        taken: Timestamp,
    ) {
        let calls = self.model_calls();
        assert!(
            !daemon.resumable_sessions().unwrap().contains(&session),
            "a daemon does not resume it by itself"
        );
        assert!(
            daemon.continuable_sessions().unwrap().is_empty(),
            "nor continue it"
        );
        assert_eq!(self.turn(turn).status, TurnStatus::Failed);
        assert_eq!(
            self.ending(turn).detail,
            oath_runtime::recovery::RESTORED_WAIT_DETAIL
        );
        assert_eq!(
            self.events(&EventQuery::for_stream(StreamRef::turn(turn)))
                .iter()
                .filter(|e| matches!(e.payload, DomainEvent::TurnCompleted(_)))
                .count(),
            1,
            "ended once"
        );
        let holds = self.holds(session);
        assert_eq!(holds.len(), 1, "{holds:?}");
        let held = hold_of(&holds[0]);
        assert_eq!(
            held.reason,
            oath_core::session::ContinuationHeldReason::Restored
        );
        assert_eq!(held.backup_taken_at, Some(taken));
        assert_eq!(held.turn_id, turn);
        assert_eq!(self.held_now(session).as_ref(), Some(held));
        assert_eq!(self.model_calls(), calls, "no model was called");
    }
}

fn tool_call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

// A backup taken while a root turn waited joined on a child whose turn ran,
// restored, and a start: the child is lost, and the root's turn, whose wait
// that ends, is ended for its person rather than resumed by itself, its task
// held `RESTORED` with no model called; its join ended saying the store was
// restored; the person's resume continues the task.
#[test]
fn a_restored_turn_joined_on_a_running_child_waits_for_its_person() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let explore = tool_call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find where answer is defined",
                            "budget": { "max_calls": 6 } }),
    );
    let join = tool_call("agents.join", serde_json::json!({}));
    let read = tool_call("inspect.file", serde_json::json!({ "path": "src/lib.rs" }));
    let host = lab.structured(&[explore, join, read]);
    let session_id = block_on(host.create_session("understand the answer")).unwrap();
    let waited = block_on(host.prompt(session_id, "find the answer", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    assert_eq!(
        waited.waiting_on_agents.len(),
        1,
        "the root waits on its child"
    );
    let child = waited.waiting_on_agents[0];
    drop(host);
    // The backup is taken while the child's turn runs: its question
    // answered, and its turn resumed.
    let question = lab.pending(session_id).remove(0);
    lab.desk()
        .resolve(
            question.id,
            oath_core::capability::ApprovalResolution::AllowedOnce,
            oath_core::principal::LOCAL_USER,
        )
        .unwrap();
    let childs = session::list_turns(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .into_iter()
        .find(|turn| turn.agent_id == Some(child))
        .unwrap();
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(childs.id),
                lab.clock.now(),
                DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id: childs.id }),
            )
            .session(session_id)
            .agent(child)
            .build(),
            vec![StateMutation::ResumeTurn { turn_id: childs.id }],
        )
        .unwrap();
    let taken = lab.clock.now();
    lab.clock
        .advance(std::time::Duration::from_secs(3 * 24 * 60 * 60));
    lab.restored(taken);

    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert_eq!(
        oath_store::repository::agent::get_agent(&lab.db.reader().unwrap(), child)
            .unwrap()
            .unwrap()
            .status,
        oath_core::agent::AgentStatus::Lost
    );
    lab.assert_held_restored(&daemon, session_id, waited.turn_id, taken);
    let join = lab.cancelled(session_id, "agents.join");
    assert_eq!(join.len(), 1, "{join:?}");
    assert!(join[0].contains("the store was restored"), "{join:?}");
    // The child's own call, in a turn its host left running, is told as a
    // stopped host's.
    let read = lab.cancelled(session_id, "inspect.file");
    assert_eq!(read.len(), 1, "{read:?}");
    assert!(
        read[0].contains("its host stopped before it started"),
        "{read:?}"
    );

    let resumed = lab.scripted(&[text("continued at the person's asking")]);
    let outcome = block_on(resumed.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_ne!(outcome.turn_id, waited.turn_id, "in a turn of its own");
    assert_eq!(lab.held_now(session_id), None);
}

// A backup taken while a root turn waited on a process that ran, restored, and
// a start: the process is recorded lost, and the turn, whose wait that ends, is
// ended for its person rather than resumed by itself, its task held `RESTORED`;
// the person's resume continues it.
#[test]
fn a_restored_turn_waiting_on_a_running_process_waits_for_its_person() {
    let lab = Lab::new();
    let session = lab.session();
    let process: oath_core::ids::ProcessId = lab.writer.ids().next();
    lab.running_process(&session, None, process);
    let host = lab.scripted(&[
        tool_call(
            "process.wait",
            serde_json::json!({ "process_ids": [process] }),
        ),
        text("unused"),
    ]);
    let waited =
        block_on(host.prompt(session.id, "wait for the fetch", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    assert_eq!(waited.waiting_on_processes, vec![process]);
    drop(host);
    let taken = lab.clock.now();
    lab.clock.advance(std::time::Duration::from_secs(60));
    lab.restored(taken);

    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert_eq!(
        oath_store::repository::process::get(&lab.db.reader().unwrap(), process)
            .unwrap()
            .unwrap()
            .status,
        oath_core::process::ProcessStatus::Lost
    );
    lab.assert_held_restored(&daemon, session.id, waited.turn_id, taken);
    let wait = lab.cancelled(session.id, "process.wait");
    assert_eq!(wait.len(), 1, "{wait:?}");
    assert!(wait[0].contains("the store was restored"), "{wait:?}");

    let resumed = lab.scripted(&[text("continued at the person's asking")]);
    let outcome = block_on(resumed.resume(session.id, Cancellation::new())).unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(lab.held_now(session.id), None);
}

// A restored turn waiting on its approval waits for its person already, and is
// left: a start within the approval's day neither ends it nor holds it. A start
// past the day expires the approval, which ends the wait, and the turn is then
// ended for its person, held `RESTORED`, rather than resumed with the expiry as
// its answer.
#[test]
fn a_restored_turn_waiting_on_an_approval_is_left_within_its_day_and_held_once_it_lapses() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let session = lab.session();
    let host = lab.scripted(&[tool_call(
        "inspect.file",
        serde_json::json!({ "path": "src/lib.rs" }),
    )]);
    let waited = block_on(host.prompt(session.id, "read the answer", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    drop(host);
    let taken = lab.clock.now();
    lab.clock.advance(std::time::Duration::from_secs(60 * 60));
    lab.restored(taken);

    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert_eq!(lab.turn(waited.turn_id).status, TurnStatus::Waiting);
    assert_eq!(lab.pending(session.id).len(), 1, "its question waits");
    assert!(!daemon.resumable_sessions().unwrap().contains(&session.id));
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    assert!(lab.holds(session.id).is_empty());

    lab.clock
        .advance(oath_execution::approval::APPROVAL_LIFETIME);
    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert!(lab.pending(session.id).is_empty(), "its question lapsed");
    lab.assert_held_restored(&daemon, session.id, waited.turn_id, taken);
    let read = lab.cancelled(session.id, "inspect.file");
    assert_eq!(read.len(), 1, "{read:?}");
    assert!(read[0].contains("the store was restored"), "{read:?}");
}

// A wait written after the restore follows the ordinary rule. A restored turn
// waiting on its approval, answered by its person after the restore, goes on
// and waits on a process; its host stops, and the next start resumes it by
// itself once the process is recorded lost, holding nothing, since its person
// set it going again after the restore.
#[test]
fn a_wait_written_after_the_restore_is_resumed_by_itself() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let session = lab.session();
    let host = lab.scripted(&[tool_call(
        "inspect.file",
        serde_json::json!({ "path": "src/lib.rs" }),
    )]);
    let waited = block_on(host.prompt(session.id, "read the answer", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    drop(host);
    lab.clock.advance(std::time::Duration::from_secs(60));
    lab.restored(lab.clock.now());
    lab.clock.advance(std::time::Duration::from_secs(60));
    lab.start_after(HostKind::Daemon, None);

    // The person answers after the restore; the turn goes on and waits.
    let process: oath_core::ids::ProcessId = lab.writer.ids().next();
    lab.running_process(&session, None, process);
    let question = lab.pending(session.id).remove(0);
    lab.desk()
        .resolve(
            question.id,
            oath_core::capability::ApprovalResolution::AllowedOnce,
            session.principal,
        )
        .unwrap();
    let host = lab.scripted(&[
        tool_call(
            "process.wait",
            serde_json::json!({ "process_ids": [process] }),
        ),
        text("unused"),
    ]);
    let again = block_on(host.resume(session.id, Cancellation::new())).unwrap();
    assert_eq!(again.turn_id, waited.turn_id, "the same turn goes on");
    assert_eq!(again.outcome, LoopOutcome::Waiting, "{again:?}");
    assert_eq!(again.waiting_on_processes, vec![process]);
    drop(host);

    lab.clock.advance(std::time::Duration::from_secs(60));
    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert_eq!(lab.turn(waited.turn_id).status, TurnStatus::Waiting);
    assert!(daemon.resumable_sessions().unwrap().contains(&session.id));
    assert!(lab.holds(session.id).is_empty());
    let resumed = lab.scripted(&[text("the fetch was lost")]);
    let outcome = block_on(resumed.resume(session.id, Cancellation::new())).unwrap();
    assert_eq!(outcome.turn_id, waited.turn_id);
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
}

// A task a daemon held before the backup was taken, its host down too long, is
// held again once the store is restored, `RESTORED` and naming the backup,
// which every client then reads back; a later start holds it no third time.
#[test]
fn a_task_held_before_its_backup_is_held_restored_once_the_store_is_restored() {
    let lab = Lab::new();
    let (_, session) = lab.talked(1, &[]);
    let turn = lab.left_running(&session);
    let died = lab.latest_event_at();
    lab.clock
        .advance(std::time::Duration::from_secs(2 * 60 * 60));
    let (daemon, _) = lab.start_after(HostKind::Daemon, Some(died));
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 1, "{holds:?}");
    assert_eq!(
        hold_of(&holds[0]).reason,
        oath_core::session::ContinuationHeldReason::DownTooLong
    );

    let taken = lab.clock.now();
    lab.clock
        .advance(std::time::Duration::from_secs(7 * 24 * 60 * 60));
    lab.restored(taken);
    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 2, "{holds:?}");
    let held = hold_of(&holds[1]);
    assert_eq!(
        held.reason,
        oath_core::session::ContinuationHeldReason::Restored
    );
    assert_eq!(held.backup_taken_at, Some(taken));
    assert_eq!(held.turn_id, turn);
    assert_eq!(lab.held_now(session.id).as_ref(), Some(held));

    lab.clock.advance(std::time::Duration::from_secs(60));
    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    assert_eq!(lab.holds(session.id).len(), 2, "held once for the restore");

    // Restored again, from a backup taken since, it names that one.
    let since = lab.clock.now();
    lab.clock.advance(std::time::Duration::from_secs(60));
    lab.restored(since);
    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    let holds = lab.holds(session.id);
    assert_eq!(holds.len(), 3, "{holds:?}");
    assert_eq!(hold_of(&holds[2]).backup_taken_at, Some(since));
    assert_eq!(
        lab.held_now(session.id)
            .and_then(|held| held.backup_taken_at),
        Some(since)
    );
}

// A restored turn waiting for its person is left as it is: one whose question
// to its person is pending, which a start must not withdraw, and one whose
// session its person paused, which its person's resume alone moves. Neither is
// ended, held or resumed by itself.
#[test]
fn a_restored_turn_waiting_for_its_persons_answer_or_resume_is_left_as_it_is() {
    let lab = Lab::new();
    let asking = lab.session();
    let host = lab.scripted(&[tool_call(
        "person.ask",
        serde_json::json!({ "question": "Which branch?", "choices": ["main", "dev"] }),
    )]);
    let asked =
        block_on(host.prompt(asking.id, "open the pull request", Cancellation::new())).unwrap();
    assert_eq!(asked.outcome, LoopOutcome::Waiting, "{asked:?}");
    let question = asked.waiting_on_question.expect("it waits on its question");
    drop(host);
    let paused = lab.session();
    let process: oath_core::ids::ProcessId = lab.writer.ids().next();
    lab.running_process(&paused, None, process);
    let host = lab.scripted(&[
        tool_call(
            "process.wait",
            serde_json::json!({ "process_ids": [process] }),
        ),
        text("unused"),
    ]);
    let waited =
        block_on(host.prompt(paused.id, "wait for the fetch", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    host.pause(paused.principal, paused.id).unwrap();
    drop(host);
    lab.clock.advance(std::time::Duration::from_secs(60));
    lab.restored(lab.clock.now());

    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert_eq!(lab.turn(asked.turn_id).status, TurnStatus::Waiting);
    assert_eq!(
        oath_store::repository::person_question::get(&lab.db.reader().unwrap(), question)
            .unwrap()
            .unwrap()
            .status,
        oath_core::session::PersonQuestionStatus::Pending,
        "its question still waits for its person"
    );
    assert_eq!(lab.turn(waited.turn_id).status, TurnStatus::Waiting);
    let resumable = daemon.resumable_sessions().unwrap();
    assert!(!resumable.contains(&asking.id) && !resumable.contains(&paused.id));
    assert!(daemon.continuable_sessions().unwrap().is_empty());
    assert!(lab.holds(asking.id).is_empty() && lab.holds(paused.id).is_empty());
}

// A backup taken while a root turn waited joined on a child that waited on its
// approval, restored and started a day later: the approval lapses, which ends
// both waits; the root's turn is ended once for its person, its task held
// `RESTORED`, and the child's waiting turn resumes nothing by itself either.
#[test]
fn a_restored_turn_joined_on_a_child_whose_approval_lapsed_waits_for_its_person() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let explore = tool_call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find where answer is defined",
                            "budget": { "max_calls": 6 } }),
    );
    let join = tool_call("agents.join", serde_json::json!({}));
    let read = tool_call("inspect.file", serde_json::json!({ "path": "src/lib.rs" }));
    let host = lab.structured(&[explore, join, read]);
    let session_id = block_on(host.create_session("understand the answer")).unwrap();
    let waited = block_on(host.prompt(session_id, "find the answer", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    drop(host);
    let taken = lab.clock.now();
    lab.clock.advance(std::time::Duration::from_secs(60));
    lab.restored(taken);
    lab.clock
        .advance(oath_execution::approval::APPROVAL_LIFETIME);

    let (daemon, _) = lab.start_after(HostKind::Daemon, None);
    assert!(
        lab.pending(session_id).is_empty(),
        "the child's question lapsed"
    );
    lab.assert_held_restored(&daemon, session_id, waited.turn_id, taken);
}

/// What a turn was admitted with: its intent and its own budget.
fn allocation_of(
    lab: &Lab,
    turn: TurnId,
) -> (
    Option<oath_core::session::TurnIntent>,
    oath_core::budget::Budget,
) {
    let reader = lab.db.reader().unwrap();
    let turn = session::get_turn(&reader, turn).unwrap().unwrap();
    let budget = oath_store::repository::budget::get(&reader, turn.budget_id.unwrap())
        .unwrap()
        .unwrap();
    (turn.intent, budget)
}

// A task its host's death interrupted, continued by a host by itself, is
// continued within what is left of the interrupted turn's allocation, not a new
// one: a turn admitted unattended with sixteen model calls, interrupted after
// ten, is continued with six, carved from it and unattended as it was, and
// stops there.
#[test]
fn a_continuation_a_host_starts_has_what_is_left_of_its_predecessors_allocation() {
    let lab = Lab::new();
    let session = lab.session();
    let (interrupted, given) = lab.running_unattended_turn(&session, 16, 10);
    let _ = lab.start(HostKind::Embedded);
    let reads: Vec<serde_json::Value> = (0..20)
        .map(|_| tool_call("inspect.file", serde_json::json!({ "path": "src/lib.rs" })))
        .chain([text("done")])
        .collect();
    let runtime = lab.scripted(&reads);
    let outcome = block_on(runtime.resume(session.id, Cancellation::new())).unwrap();
    assert_ne!(outcome.turn_id, interrupted, "continued in a new turn");
    let (intent, carved) = allocation_of(&lab, outcome.turn_id);
    assert_eq!(intent, Some(oath_core::session::TurnIntent::Unattended));
    assert_eq!(
        carved.parent_budget_id,
        Some(given),
        "carved from its predecessor's"
    );
    assert_eq!(
        carved.limits.max_calls,
        Some(6),
        "sixteen less the ten it made"
    );
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    assert_eq!(outcome.model_calls, 6);
}

// Q4: a person's resume of a task its host's death interrupted is the
// person's act, and admits a new allocation for the intent it declares.
#[test]
fn a_persons_resume_of_an_interrupted_task_admits_a_new_allocation() {
    let lab = Lab::new();
    let session = lab.session();
    let _ = lab.running_unattended_turn(&session, 16, 10);
    let _ = lab.start(HostKind::Embedded);
    let runtime = lab.scripted(&[text("done")]);
    let outcome = block_on(runtime.resume_declaring(
        Some(session.principal),
        session.id,
        Some(oath_core::session::TurnIntent::Unattended),
        Cancellation::new(),
    ))
    .unwrap()
    .expect("a turn went on");
    let (intent, fresh) = allocation_of(&lab, outcome.turn_id);
    assert_eq!(intent, Some(oath_core::session::TurnIntent::Unattended));
    assert_eq!(fresh.parent_budget_id, None, "carved from nothing");
    assert_eq!(
        fresh.limits.max_calls,
        oath_runtime::TurnLimits::unattended().resources.max_calls,
        "the host's unattended limits, whole"
    );
}
