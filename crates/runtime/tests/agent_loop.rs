//! The agent loop, end to end, against a scripted model.
//!
//! The design lists the deterministic scripted-model tests the loop should have.
//! The ones whose subsystems exist at are here:
//!
//! ```text
//! final answer only                                   ✓
//! one tool call                                       ✓
//! multi-tool call                                     ✓
//! tool failure                                        ✓
//! model failure                                       ✓
//! cancellation                                        ✓
//! budget exhaustion                                   ✓
//! context overflow                                    ✓
//! stale task-state update                             ✓
//! task-state proposal attempting a contract change    ✓
//! crash between model result and tool dispatch        ✓
//! Python execution
//! child delegation
//! model failure/fallback, in configured_deployments.rs, where
//!                         a second route exists to fall back to
//! user steering — needs a client that can interrupt
//! tool failure/retry — a failure is fed back for the model to
//!                         retry; acting on `RecoveryStrategy` needs the startup
//!                         recovery pass, a blind retry
//! crash between the model result and tool dispatch
//!                         The journaling that makes it
//!                         recoverable is asserted here (intent before effect,
//!                         and an ambiguous outcome left unsettled); killing a
//!                         process mid-turn and reconciling on restart is the
//!                         recovery pass that milestone builds
//! ```
//!
//! Every one is deterministic: a scripted model, a fixed clock, a temporary
//! workspace.

use std::sync::Arc;

use oath_core::event::{DomainEvent, EventType, GlobalSeq};
use oath_core::ids::SessionId;
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::task::TaskStatus;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime, TurnLimits,
    TurnOutcome, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

/// A workspace, a store, and a runtime driven by a script.
struct Harness {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
    runtime: InProcessSessionRuntime,
}

impl Harness {
    fn with(script: &str) -> Self {
        Self::configured(script, tool_capabilities(), TurnLimits::default())
    }

    fn configured(script: &str, capabilities: Vec<&str>, limits: TurnLimits) -> Self {
        Self::limited(script, capabilities, limits, false)
    }

    /// A harness whose limits are a person's `[turn]` where `from_settings`
    /// says so, else an embedding's.
    fn limited(
        script: &str,
        capabilities: Vec<&str>,
        limits: TurnLimits,
        from_settings: bool,
    ) -> Self {
        let dir = crate::scratch::tempdir().expect("temp dir");
        let workspace = dir.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n\n\
             #[test]\nfn adds() {\n    assert_eq!(add(2, 2), 4);\n}\n",
        )
        .unwrap();

        let db = Arc::new(
            Database::open(DatabaseConfig::new(dir.path().join("state.db"))).expect("open db"),
        );
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .expect("artifact store"),
        );

        let config = RuntimeConfig::new(
            &workspace,
            ModelSource::Scripted {
                script: script.to_owned(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(capabilities)
        .expect("valid capabilities");
        let config = if from_settings {
            config.with_turn_settings(limits)
        } else {
            config.with_limits(limits)
        }
        // A retry waits nothing here; the chain's timing is its own test's.
        .with_retry_timing(oath_runtime::live::RetryTiming {
            backoff: [std::time::Duration::ZERO; 2],
            longest_wait: std::time::Duration::from_secs(30),
            // A test waits for no limit to pass.
            patience: Some(std::time::Duration::ZERO),
        });

        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            clock.clone(),
            config,
        )
        .expect("build runtime");

        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
            runtime,
        }
    }

    /// This harness, on a host that cannot build a sandbox.
    fn without_a_sandbox(mut self) -> Self {
        self.runtime =
            self.runtime
                .with_sandbox_backend(Arc::new(oath_execution::BubblewrapBackend::at(
                    "/nonexistent/bwrap",
                )));
        self
    }

    /// A second runtime over the same database, as a restarted process would be.
    fn restart(&self, script: &str) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: script.to_owned(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .expect("valid capabilities")
        // A retry waits nothing here; the chain's timing is its own test's.
        .with_retry_timing(oath_runtime::live::RetryTiming {
            backoff: [std::time::Duration::ZERO; 2],
            longest_wait: std::time::Duration::from_secs(30),
            // A test waits for no limit to pass.
            patience: Some(std::time::Duration::ZERO),
        });
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .expect("rebuild runtime")
    }

    fn workspace_file(&self, relative: &str) -> String {
        std::fs::read_to_string(self.dir.path().join("workspace").join(relative))
            .expect("read workspace file")
    }

    fn event_types(&self, session_id: SessionId) -> Vec<String> {
        let store = oath_store::SqliteEventStore::from_writer(&self.writer);
        store
            .read(&EventQuery::for_session(session_id))
            .expect("read events")
            .into_iter()
            .map(|envelope| envelope.event_type.as_str().to_owned())
            .collect()
    }

    fn all_events(&self) -> Vec<oath_core::event::EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .expect("read events")
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// A script of `RESPOND` turns, built from output items.
fn script(turns: &[serde_json::Value]) -> String {
    serde_json::json!({ "turns": turns }).to_string()
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn tool(call_id: &str, name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": call_id,
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

fn tools(calls: &[(&str, &str, serde_json::Value)]) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": calls.iter().map(|(id, name, arguments)| serde_json::json!({
            "kind": "TOOL_CALL",
            "call_id": id,
            "name": name,
            "arguments": arguments.to_string()
        })).collect::<Vec<_>>()
    })
}

fn run(harness: &Harness, session: SessionId, prompt: &str) -> TurnOutcome {
    runtime()
        .block_on(harness.runtime.prompt(session, prompt, Cancellation::new()))
        .expect("the turn ran")
}

fn open(harness: &Harness, objective: &str) -> SessionId {
    runtime()
        .block_on(harness.runtime.create_session(objective))
        .expect("session created")
}

// --------------------------------------------------------------------------------
// The shape of a turn
// --------------------------------------------------------------------------------

#[test]
fn a_final_answer_completes_the_turn_and_not_the_task() {
    // "A final message does not automatically mark the task complete." The
    // distinction in the outcome vocabulary.
    let h = Harness::with(&script(&[text("add subtracts instead of adding")]));
    let session = open(&h, "explain what add does");
    let outcome = run(&h, session, "what does add do?");

    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_ne!(outcome.outcome, LoopOutcome::TaskComplete);
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("add subtracts instead of adding")
    );
    assert_eq!(outcome.model_calls, 1);
    assert_eq!(outcome.tool_calls, 0);
    // The turn is over and the task is not. The runtime moved the task to
    // RUNNING deterministically when work began, and only a validated proposal
    // judged against the success criteria can complete it.
    assert_eq!(outcome.task_status, TaskStatus::Running);
}

#[test]
fn a_turn_writes_the_whole_event_sequence_the_loop_specifies() {
    // 20 transaction boundaries, in order. A loop that does the work and
    // records half of it is a loop nothing can recover from.
    let h = Harness::with(&script(&[text("done")]));
    let session = open(&h, "say something");
    run(&h, session, "hello");

    let types = h.event_types(session);
    let mut expected = vec!["session.created"];
    // The root's grants are records from the session's start, one per
    // configured capability.
    expected.extend(std::iter::repeat_n(
        "capability.grant.issued",
        tool_capabilities().len(),
    ));
    expected.extend([
        "session.user_message.received",
        // Called by it, until its agent says better.
        "session.title.set",
        "turn.started",
        // The task moves to RUNNING as work begins: a deterministic host
        // update, evented like any other execution-state change.
        "task.state.updated",
        "context.demand.planned",
        // The agent's first decision for its task begins the lease that
        // holds its route, committed with it.
        "inference.route.lease.started",
        "inference.route.selected",
        "context.compilation.started",
        "context.compiled",
        "inference.invocation.started",
        "inference.invocation.completed",
        "session.assistant_message.completed",
        "turn.completed",
        // A root turn's end with nothing running is a quiescent point, and
        // is checkpointed.
        "runtime.checkpoint.created",
    ]);
    assert_eq!(types, expected, "got {types:?}");
}

#[test]
fn two_sessions_on_one_directory_share_its_workspace_root() {
    // 3: a workspace-scoped rule or trust record about a directory must bind
    // every session on it, which it can only do if every session names the same
    // workspace.
    let h = Harness::with(&script(&[text("one"), text("two")]));
    let workspace_of = |session: SessionId| {
        let reader = h.db.reader().unwrap();
        let agent = oath_store::repository::session::get(&reader, session)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap();
        oath_store::repository::agent::get_agent(&reader, agent)
            .unwrap()
            .unwrap()
            .workspace_id
            .unwrap()
    };
    let first = workspace_of(open(&h, "first"));
    let second = workspace_of(open(&h, "second"));
    assert_eq!(first, second);
    let root = oath_store::repository::workspace::get(&h.db.reader().unwrap(), first)
        .unwrap()
        .expect("the root is recorded");
    assert!(root.is_root());
    let recorded = h
        .all_events()
        .iter()
        .filter(|e| e.event_type.as_str() == "workspace.created")
        .count();
    assert_eq!(recorded, 1, "recorded once, by the first session");
}

#[test]
fn every_event_type_written_is_in_the_milestone_one_catalogue() {
    // Event model closes the set at sixteen identifiers. A loop that invents a
    // seventeenth would put a name in the ledger no catalogue explains.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        text("looked"),
    ]));
    let session = open(&h, "read the file");
    run(&h, session, "read src/lib.rs");

    let catalogue: Vec<&str> = vec![
        "session.created",
        "session.user_message.received",
        // What the session is called, from its first prompt.
        "session.title.set",
        "session.assistant_message.completed",
        "turn.started",
        "turn.completed",
        "context.demand.planned",
        "context.compilation.started",
        "context.compiled",
        "inference.route.selected",
        "inference.invocation.started",
        "inference.invocation.completed",
        "tool.call.requested",
        // The design adds an effectful operation's authorization, the one row
        // this loop gained catalogue.
        "operation.authorized",
        "operation.started",
        "operation.completed",
        "operation.failed",
        "task.state.updated",
        // The design records the session's directory as a workspace root the
        // first time a session opens it.
        "workspace.created",
        // The design stores the root's grants, issued at the session's start
        // and brought into line with the host's configuration as each turn
        // starts.
        "capability.grant.issued",
        "capability.grant.revoked",
        // The design records the model and the deployment a host routes to when
        // it is built, so a decision names a record.
        "inference.model.recorded",
        "inference.deployment.recorded",
        // And the lease that holds an agent's route for its task, and a change
        // of its deployment's health.
        "inference.route.lease.started",
        "inference.route.lease.ended",
        "inference.deployment.health.changed",
        // The design checkpoints a session where its root's turn ends.
        "runtime.checkpoint.created",
    ];
    for envelope in h.all_events() {
        assert!(
            catalogue.contains(&envelope.event_type.as_str()),
            "{} is not in a later version catalogue",
            envelope.event_type
        );
    }
}

// --------------------------------------------------------------------------------
// Tools
// --------------------------------------------------------------------------------

#[test]
fn one_tool_call_becomes_an_operation_and_comes_back_as_context() {
    // 20 (every effectful action becomes an Operation), (a tool result becomes
    // events and observations rather than a conversation append), (a request is
    // not proof the effect occurred, so it is three events).
    let h = Harness::with(&script(&[
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        text("it subtracts"),
    ]));
    let session = open(&h, "read the file");
    let outcome = run(&h, session, "what does add do?");

    assert_eq!(outcome.tool_calls, 1);
    assert_eq!(outcome.model_calls, 2, "the result went back to the model");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);

    let types = h.event_types(session);
    for expected in [
        "tool.call.requested",
        "operation.authorized",
        "operation.started",
        "operation.completed",
    ] {
        assert!(types.contains(&expected.to_owned()), "missing {expected}");
    }

    let observation = h
        .all_events()
        .into_iter()
        .find_map(|envelope| match envelope.payload {
            DomainEvent::OperationCompleted(completed) => Some(completed),
            _ => None,
        })
        .expect("an operation completed");
    let rendered = format!("{:?}", observation.observation);
    assert!(
        rendered.contains("a - b"),
        "the file's content reached the record"
    );
}

#[test]
fn several_tool_calls_in_one_response_all_run() {
    // Read-only independent operations may execute together, and the
    // runtime records each child operation.
    let h = Harness::with(&script(&[
        tools(&[
            (
                "1",
                "inspect.file",
                serde_json::json!({ "path": "src/lib.rs" }),
            ),
            ("2", "inspect.search", serde_json::json!({ "query": "add" })),
        ]),
        text("read both"),
    ]));
    let session = open(&h, "look around");
    let outcome = run(&h, session, "look around");

    assert_eq!(outcome.tool_calls, 2);
    let types = h.event_types(session);
    assert_eq!(
        types.iter().filter(|t| *t == "tool.call.requested").count(),
        2
    );
    assert_eq!(
        types.iter().filter(|t| *t == "operation.completed").count(),
        2
    );
}

// Neighbouring calls that only read run beside one another: each has started before any is
// recorded as ended, and they are recorded in the order the model made them, a failure among
// them included. What changes something waits for the reads before it, and the read after it
// sees what it changed.
#[test]
fn neighbouring_reads_run_together_and_a_change_waits_its_turn() {
    let read = |path: &str| serde_json::json!({ "path": path });
    let h = Harness::with(&script(&[
        tools(&[
            ("1", "inspect.file", read("src/lib.rs")),
            ("2", "inspect.file", read("src/missing.rs")),
            ("3", "inspect.search", serde_json::json!({ "query": "add" })),
            (
                "4",
                "patch",
                serde_json::json!({
                    "path": "src/lib.rs",
                    "operations": [{ "op": "REPLACE_RANGE", "first_line": 2, "last_line": 2,
                                     "content": "    a + b" }]
                }),
            ),
            ("5", "inspect.file", read("src/lib.rs")),
        ]),
        text("fixed"),
    ]));
    let session = open(&h, "fix add");
    let outcome = run(&h, session, "fix add");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(outcome.tool_calls, 5);

    let mut requested = Vec::new();
    let mut order = Vec::new();
    for envelope in h.all_events() {
        let mut step = |what: &str, operation| {
            if let Some(at) = requested.iter().position(|known| *known == operation) {
                order.push(format!("{what}{}", at + 1));
            }
        };
        match envelope.payload {
            DomainEvent::ToolCallRequested(call) => requested.push(call.operation_id),
            DomainEvent::OperationStarted(started) => step("start", started.operation_id),
            DomainEvent::OperationCompleted(done) => step("end", done.operation_id),
            DomainEvent::OperationFailed(failed) => step("end", failed.operation_id),
            _ => {}
        }
    }
    assert_eq!(
        order,
        [
            "start1", "start2", "start3", "end1", "end2", "end3", "start4", "end4", "start5",
            "end5"
        ]
    );
    let shown = h
        .all_events()
        .into_iter()
        .filter_map(|envelope| match envelope.payload {
            DomainEvent::OperationCompleted(done) if done.operation_id == requested[4] => {
                Some(format!("{done:?}"))
            }
            _ => None,
        })
        .collect::<String>();
    assert!(shown.contains("a + b"), "{shown}");
}

// A command that says it only reads runs beside another that does, and is held to its word: what
// it would write is refused by its sandbox, and the folder is as it was.
#[test]
fn a_command_that_only_reads_runs_beside_another_and_can_write_nothing() {
    let command = |script: &str| {
        serde_json::json!({ "argv": ["/bin/sh", "-c", script], "reads_only": true,
                            "timeout_ms": 20_000 })
    };
    let h = Harness::with(&script(&[
        tools(&[
            ("1", "exec", command("wc -l src/lib.rs")),
            (
                "2",
                "exec",
                command("echo changed > src/lib.rs || echo it cannot"),
            ),
            (
                "3",
                "exec",
                serde_json::json!({ "argv": ["/bin/true"], "reads_only": true,
                    "grants": [{ "capability": "network.connect",
                                 "destinations": ["example.com:443"] }] }),
            ),
        ]),
        text("looked"),
    ]));
    let before = h.workspace_file("src/lib.rs");
    let session = open(&h, "look");
    let outcome = run(&h, session, "look");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(h.workspace_file("src/lib.rs"), before);
    let (mut started, mut together, mut said) = (0, 0, String::new());
    for envelope in h.all_events() {
        match envelope.payload {
            DomainEvent::OperationStarted(_) => {
                started += 1;
                together = together.max(started);
            }
            DomainEvent::OperationCompleted(done) => {
                started -= 1;
                said.push_str(&format!("{done:?}"));
            }
            DomainEvent::OperationFailed(failed) => {
                said.push_str(&failed.error);
            }
            _ => {}
        }
    }
    assert_eq!(together, 2, "both before either ended");
    assert!(said.contains("it cannot"), "{said}");
    assert!(said.contains("nothing of its own"), "{said}");
}

// The limit on an answer's calls counts each read of a group: those past it are refused, and
// those before it run.
#[test]
fn reads_that_run_together_are_each_counted_against_the_turns_limit() {
    let read = || serde_json::json!({ "path": "src/lib.rs" });
    let h = Harness::configured(
        &script(&[
            tools(&[
                ("1", "inspect.file", read()),
                ("2", "inspect.search", serde_json::json!({ "query": "add" })),
                ("3", "inspect.search", serde_json::json!({ "query": "sub" })),
            ]),
            text("enough"),
        ]),
        vec!["filesystem.read"],
        TurnLimits {
            max_tool_calls: Some(2),
            ..TurnLimits::default()
        },
    );
    let session = open(&h, "look");
    let outcome = run(&h, session, "look");
    assert_eq!(outcome.tool_calls, 2);
    let types = h.event_types(session);
    let count = |kind: &str| types.iter().filter(|known| *known == kind).count();
    assert_eq!(count("operation.started"), 2);
    assert_eq!(count("operation.completed"), 2);
}

#[test]
fn a_tool_failure_is_fed_back_rather_than_ending_the_turn() {
    // Typed errors so the model can act on them. A failure the model never
    // sees is a failure it repeats.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/missing.rs" }),
        ),
        text("that file does not exist"),
    ]));
    let session = open(&h, "read a file");
    let outcome = run(&h, session, "read src/missing.rs");

    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(outcome.model_calls, 2);
    let failed = h
        .all_events()
        .into_iter()
        .find_map(|envelope| match envelope.payload {
            DomainEvent::OperationFailed(failed) => Some(failed),
            _ => None,
        })
        .expect("the operation failed");
    assert!(failed.error.contains("not found"), "{}", failed.error);
}

#[test]
fn the_slice_inspects_edits_and_tests() {
    // Acceptance scenario, minus the restart: "user asks agent to inspect small
    // repo, make one edit, run test, receive answer".
    let h = Harness::with(&script(&[
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        tool(
            "2",
            "patch",
            serde_json::json!({
                "path": "src/lib.rs",
                "operations": [{
                    "op": "REPLACE_RANGE",
                    "first_line": 2,
                    "last_line": 2,
                    "content": "    a + b"
                }]
            }),
        ),
        tool(
            "3",
            "exec",
            serde_json::json!({
                "argv": ["/bin/sh", "-c", "grep -q 'a + b' src/lib.rs && echo ok"],
                "timeout_ms": 10000
            }),
        ),
        text("fixed: add was subtracting, and the check now passes"),
    ]));
    let session = open(&h, "make add() add");
    let outcome = run(&h, session, "add() subtracts. fix it and check.");

    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(outcome.tool_calls, 3);
    assert!(
        h.workspace_file("src/lib.rs").contains("a + b"),
        "the edit landed in the workspace"
    );
    assert!(
        outcome.assistant_message.unwrap().contains("fixed"),
        "and the user got an answer"
    );

    // The patch's diff went to the artifact store rather than inline.
    let referenced: Vec<_> = h
        .all_events()
        .into_iter()
        .flat_map(|envelope| envelope.artifact_refs)
        .collect();
    assert!(
        !referenced.is_empty(),
        "the diff and the output are artifacts"
    );
    for reference in referenced {
        assert!(
            h.artifacts.exists(reference.artifact_id).unwrap(),
            "an event references an artifact that is not there"
        );
    }
}

// As built 2026-11-16: a patch's operations each change the line they name in
// the file as read, the insertion at its top moving neither replacement below
// it, found when patch replaced the line two above the one it named and left
// the code it meant to replace.
#[test]
fn a_patchs_operations_each_change_the_line_they_name_in_the_file_as_read() {
    let h = Harness::with(&script(&[
        tool(
            "1",
            "patch",
            serde_json::json!({
                "path": "src/lib.rs",
                "operations": [
                    {
                        "op": "INSERT",
                        "before_line": 1,
                        "content": "// adds two numbers\n// and nothing else\n"
                    },
                    { "op": "REPLACE_RANGE", "first_line": 2, "last_line": 2, "content": "    a + b" },
                    {
                        "op": "REPLACE_RANGE",
                        "first_line": 7,
                        "last_line": 7,
                        "content": "    assert_eq!(add(2, 3), 5);"
                    }
                ]
            }),
        ),
        text("added"),
    ]));
    let session = open(&h, "make add() add");
    let outcome = run(&h, session, "fix add() and its test");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        h.workspace_file("src/lib.rs"),
        "// adds two numbers\n// and nothing else\npub fn add(a: i32, b: i32) -> i32 {\n    \
         a + b\n}\n\n#[test]\nfn adds() {\n    assert_eq!(add(2, 3), 5);\n}\n"
    );
}

#[test]
fn each_effect_is_marked_dispatched_before_it_leaves_and_a_read_is_not() {
    // The operation row is the outbox item, and a commit of its own marks it
    // dispatched after it starts and immediately before its effect leaves the
    // host. A read is never marked. A patch's mark carries each file's digest
    // before; a command's comes after the supervisor registers its process and
    // before it runs.
    let h = Harness::with(&script(&[
        tools(&[
            (
                "1",
                "inspect.file",
                serde_json::json!({ "path": "src/lib.rs" }),
            ),
            (
                "2",
                "patch",
                serde_json::json!({
                    "path": "src/lib.rs",
                    "operations": [{
                        "op": "REPLACE_RANGE",
                        "first_line": 2,
                        "last_line": 2,
                        "content": "    a + b"
                    }]
                }),
            ),
            (
                "3",
                "exec",
                serde_json::json!({ "argv": ["/bin/sh", "-c", "echo ok"], "timeout_ms": 10000 }),
            ),
        ]),
        text("done"),
    ]));
    let before =
        oath_execution::capability::content_hash(h.workspace_file("src/lib.rs").as_bytes());
    let session = open(&h, "fix add");
    run(&h, session, "fix it");

    let events = h.all_events();
    let operation_of = |tool: &str| {
        events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .unwrap()
    };
    let stream = |operation: oath_core::ids::OperationId| -> Vec<String> {
        events
            .iter()
            .filter(|e| e.stream == oath_core::event::StreamRef::operation(operation))
            .map(|e| e.event_type.as_str().to_owned())
            .collect()
    };
    let reader = h.db.reader().unwrap();
    let row = |operation| {
        oath_store::repository::operation::get(&reader, operation)
            .unwrap()
            .unwrap()
    };

    let read = operation_of("inspect.file");
    assert_eq!(
        stream(read),
        [
            "operation.authorized",
            "operation.started",
            "operation.completed"
        ],
        "a read is never marked"
    );
    assert_eq!(row(read).dispatched_at, None);

    let patch = operation_of("patch");
    assert_eq!(
        stream(patch),
        [
            "operation.authorized",
            "operation.started",
            "operation.dispatched",
            "operation.completed"
        ]
    );
    let after = oath_execution::capability::content_hash(h.workspace_file("src/lib.rs").as_bytes());
    let files = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationDispatched(d) if d.operation_id == patch => Some(d.files.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        files,
        vec![oath_core::event::DispatchedFile {
            path: "src/lib.rs".to_owned(),
            before: Some(before),
            after: Some(after),
            target: Some("src/lib.rs".to_owned()),
        }]
    );
    assert!(row(patch).dispatched_at.is_some());

    let exec = operation_of("exec");
    assert_eq!(
        stream(exec),
        [
            "operation.authorized",
            "operation.started",
            "process.started",
            "operation.dispatched",
            "process.ended",
            "operation.completed"
        ],
        "registered, then marked, then run"
    );
    assert!(row(exec).dispatched_at.is_some());
}

// --------------------------------------------------------------------------------
// Authority
// --------------------------------------------------------------------------------

#[test]
fn an_allowed_operation_is_authorized_before_it_starts_and_names_its_grant() {
    // REQUESTED, then AUTHORIZED, then STARTED, each recorded, and the
    // authorization says which capability and which grant.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        text("read it"),
    ]));
    let session = open(&h, "read");
    run(&h, session, "read src/lib.rs");

    let events = h.all_events();
    let position = |kind: &str| {
        events
            .iter()
            .position(|e| e.event_type.as_str() == kind)
            .unwrap_or_else(|| panic!("no {kind}"))
    };
    assert!(position("tool.call.requested") < position("operation.authorized"));
    assert!(position("operation.authorized") < position("operation.started"));

    let authorized = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationAuthorized(a) => Some((e, a.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        authorized
            .1
            .capabilities
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["filesystem.read"]
    );
    assert_eq!(authorized.1.grant_ids.len(), 1, "the grant is named");
    let requested = &events[position("tool.call.requested")];
    assert_eq!(authorized.0.causation_id, Some(requested.id));
}

#[test]
fn an_exec_runs_as_a_registered_process_inside_its_operation() {
    // Every `exec` registers an `ATTACHED` process linked to its operation,
    // after the operation starts and before it completes, on the operation's
    // own stream and caused by the call that asked for it.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "exec",
            serde_json::json!({ "argv": ["sh", "-c", "exit 0"], "timeout_ms": 10000 }),
        ),
        text("ran it"),
    ]));
    let session = open(&h, "run");
    let outcome = run(&h, session, "run it");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);

    let events = h.all_events();
    let position = |kind: &str| {
        events
            .iter()
            .position(|e| e.event_type.as_str() == kind)
            .unwrap_or_else(|| panic!("no {kind}"))
    };
    assert!(position("operation.authorized") < position("operation.started"));
    assert!(position("operation.started") < position("process.started"));
    assert!(position("process.started") < position("process.ended"));
    assert!(position("process.ended") < position("operation.completed"));

    let requested = &events[position("tool.call.requested")];
    let DomainEvent::ToolCallRequested(call) = &requested.payload else {
        unreachable!()
    };
    let started = &events[position("process.started")];
    let DomainEvent::ProcessStarted(process) = &started.payload else {
        unreachable!()
    };
    assert_eq!(process.operation_id, Some(call.operation_id));
    assert_eq!(
        started.stream,
        oath_core::event::StreamRef::operation(call.operation_id)
    );
    assert_eq!(started.causation_id, Some(requested.id));
    assert_eq!(
        process.lifecycle_class,
        oath_core::process::ProcessLifecycleClass::Attached
    );
}

#[test]
fn a_host_that_cannot_confine_a_process_fails_the_operation_and_says_why() {
    // Nothing runs, the operation fails rather than ending
    // ambiguous (it definitely did not happen), and the refusal names the
    // operation.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "exec",
            serde_json::json!({ "argv": ["sh", "-c", "touch ran"], "timeout_ms": 10000 }),
        ),
        text("could not run it"),
    ]))
    .without_a_sandbox();
    let session = open(&h, "run");
    run(&h, session, "run it");

    assert!(!h.dir.path().join("workspace/ran").exists());
    let events = h.all_events();
    assert!(
        !events
            .iter()
            .any(|e| e.event_type.as_str() == "process.started")
    );
    assert!(
        !events
            .iter()
            .any(|e| e.event_type.as_str() == "operation.completed")
    );
    let call = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(c) => Some(c.operation_id),
            _ => None,
        })
        .unwrap();
    let denied = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::SandboxDenied(d) => Some(d.clone()),
            _ => None,
        })
        .expect("the refusal is recorded");
    assert_eq!(denied.operation_id, Some(call));
    let failed = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationFailed(f) => Some(f.status),
            _ => None,
        })
        .expect("the operation failed");
    assert_eq!(failed, oath_core::operation::OperationStatus::Failed);
}

#[test]
fn a_refused_operation_never_starts_and_its_denial_names_it() {
    // The refusal is linked to the tool call by causation, and the operation
    // goes from REQUESTED to FAILED without an `operation.started`.
    let h = Harness::configured(
        &script(&[
            tool(
                "1",
                "inspect.file",
                serde_json::json!({ "path": "src/lib.rs" }),
            ),
            text("could not read it"),
        ]),
        Vec::new(),
        TurnLimits::default(),
    );
    let session = open(&h, "read");
    run(&h, session, "read src/lib.rs");

    let events = h.all_events();
    let requested = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) => Some((e.id, r.operation_id)),
            _ => None,
        })
        .unwrap();
    let denial = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::CapabilityDenied(_)))
        .expect("the refusal is recorded");
    let DomainEvent::CapabilityDenied(payload) = &denial.payload else {
        unreachable!()
    };
    assert_eq!(payload.operation_id, Some(requested.1));
    assert_eq!(denial.causation_id, Some(requested.0));
    assert!(
        !events
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::OperationStarted(_))),
        "a refused operation never starts"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::OperationAuthorized(_)))
    );
    let reader = h.db.reader().unwrap();
    let operation = oath_store::repository::operation::get(&reader, requested.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        operation.status,
        oath_core::operation::OperationStatus::Failed
    );
    assert_eq!(operation.started_at, None);
}

#[test]
fn a_session_can_start_with_an_initial_task_whose_constraints_are_the_persons() {
    // The terms agreed at assignment are part of the task contract, fixed
    // before the first turn, and rendered at the person's standing. Not on the
    // session, and not runtime `TaskConstraint` records.
    let h = Harness::with(&script(&[text("noted")]));
    let session = runtime()
        .block_on(
            h.runtime.create_session_with(
                None,
                oath_runtime::session::InitialTask::new("fix add")
                    .with_constraints(vec!["do not touch the tests".into()]),
            ),
        )
        .unwrap();
    let records = runtime().block_on(h.runtime.snapshot(session)).unwrap();
    let task = records.task.expect("the session has its initial task");
    assert_eq!(task.constraint_words(), ["do not touch the tests"]);
    assert_eq!(records.session.current_task_id, Some(task.id));
    // The person's term, at their own standing above the project's, and not
    // repeated in the contract at the task's.
    assert_eq!(
        task.initial_constraints[0].origin,
        Some(oath_core::task::ConstraintOrigin::Person)
    );
    let fragment = oath_runtime::situation::user_constraints_fragment(&task, &[])
        .expect("the person set a term");
    assert_eq!(
        fragment.context_authority,
        oath_core::context::ContextAuthority::UserConstraint
    );
    assert!(
        fragment
            .renderings
            .iter()
            .any(|r| r.text.contains("do not touch the tests")),
        "the model is given the person's term"
    );
    assert!(
        !oath_runtime::situation::contract_fragment(&task).renderings[0]
            .text
            .contains("do not touch the tests")
    );
    let reader = h.db.reader().unwrap();
    assert!(
        oath_store::repository::constraint::list_for_task(&reader, task.id)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_session_granted_nothing_can_read_nothing() {
    // Through the whole stack: the loop runs, the tool is dispatched, the
    // broker refuses, and the workspace is never touched.
    let h = Harness::configured(
        &script(&[
            tool(
                "1",
                "inspect.file",
                serde_json::json!({ "path": "src/lib.rs" }),
            ),
            text("I was refused"),
        ]),
        Vec::new(),
        TurnLimits::default(),
    );
    let session = open(&h, "read a file");
    let outcome = run(&h, session, "read src/lib.rs");

    let failed = h
        .all_events()
        .into_iter()
        .find_map(|envelope| match envelope.payload {
            DomainEvent::OperationFailed(failed) => Some(failed),
            _ => None,
        })
        .expect("the operation was refused");
    assert!(failed.error.contains("refused"), "{}", failed.error);
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
}

#[test]
fn a_session_that_can_only_read_cannot_write() {
    let h = Harness::configured(
        &script(&[
            tool(
                "1",
                "patch",
                serde_json::json!({
                    "path": "src/lib.rs",
                    "operations": [{ "op": "REPLACE_RANGE", "first_line": 2,
                                     "last_line": 2, "content": "    a + b" }]
                }),
            ),
            text("I could not write"),
        ]),
        vec!["filesystem.read"],
        TurnLimits::default(),
    );
    let session = open(&h, "edit a file");
    run(&h, session, "fix add()");

    assert!(
        h.workspace_file("src/lib.rs").contains("a - b"),
        "a refused patch changes nothing"
    );
}

#[test]
fn nothing_but_refusals_stops_the_loop_as_policy_blocked() {
    // A turn stopped by authority is not a turn that failed. Both are
    // TurnStatus::Failed and they must stay distinguishable in the ledger.
    let refused = || {
        tool(
            "1",
            "exec",
            serde_json::json!({ "argv": ["/bin/sh", "-c", "true"] }),
        )
    };
    let h = Harness::configured(
        &script(&[refused(), refused(), refused()]),
        vec!["filesystem.read"],
        TurnLimits::default(),
    );
    let session = open(&h, "run something");
    let outcome = run(&h, session, "run the tests");

    assert_eq!(outcome.outcome, LoopOutcome::PolicyBlocked);
    assert_eq!(outcome.status, TurnStatus::Failed);
    assert_ne!(outcome.outcome, LoopOutcome::Failed);
    assert!(outcome.failure.unwrap().contains("refused"));

    let completed = h
        .all_events()
        .into_iter()
        .find_map(|envelope| match envelope.payload {
            DomainEvent::TurnCompleted(completed) => Some(completed),
            _ => None,
        })
        .expect("the turn completed");
    assert_eq!(completed.outcome, LoopOutcome::PolicyBlocked);
    assert_eq!(completed.status, TurnStatus::Failed);
}

// --------------------------------------------------------------------------------
// Task state
// --------------------------------------------------------------------------------

#[test]
fn a_valid_proposal_advances_execution_state() {
    // The whole point of `task.update`: a model reports progress, the host
    // validates it, and the change lands in the ledger and the state row
    // together.
    let h = Harness::with(&script(&[text("starting")]));
    let session = open(&h, "do the work");
    let task_id = runtime()
        .block_on(h.runtime.snapshot(session))
        .unwrap()
        .task
        .unwrap()
        .id;

    let proposing = h.restart(&script(&[
        tool(
            "1",
            "task.update",
            serde_json::json!({
                "task_id": task_id.to_string(),
                "expected_task_state_version": 2,
                "status": "RUNNING",
                "current": ["reading the failing test"],
                "active_files": ["src/lib.rs"]
            }),
        ),
        text("recorded"),
    ]));
    let outcome = runtime()
        .block_on(proposing.prompt(session, "get started", Cancellation::new()))
        .expect("the turn ran");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);

    let state = runtime()
        .block_on(proposing.snapshot(session))
        .unwrap()
        .state
        .unwrap();
    assert_eq!(
        state.version, 3,
        "the turn's own update, then the proposal's"
    );
    assert_eq!(state.status, TaskStatus::Running);
    assert_eq!(state.current, vec!["reading the failing test".to_owned()]);
    assert_eq!(state.active_files, vec!["src/lib.rs".to_owned()]);

    // One event carries the change, and its payload says what moved.
    let updated: Vec<_> = h
        .all_events()
        .into_iter()
        .filter_map(|envelope| match envelope.payload {
            DomainEvent::TaskStateUpdated(updated) => Some(updated),
            _ => None,
        })
        .collect::<Vec<_>>();

    // Two updates, and the ledger says which was which: the runtime's own
    // deterministic move to RUNNING, then the model's proposal.
    assert_eq!(updated.len(), 2);
    assert_eq!(updated[0].version, 2);
    assert_eq!(
        updated[0].changed,
        vec![oath_core::task::TaskStateField::Status],
        "the runtime moved the task to RUNNING and touched nothing else"
    );
    assert_eq!(updated[1].version, 3);
    assert_eq!(
        updated[1].changed,
        vec![
            oath_core::task::TaskStateField::Current,
            oath_core::task::TaskStateField::ActiveFiles,
        ],
        "status was already RUNNING, so the proposal did not change it"
    );
}

// A session is called by its first prompt until its agent says what the work is, with an update it makes anyway,
// and again as the work turns. What its person calls it stands over both, and the agent, told so, is not refused;
// taken back, it is called what the agent said meanwhile. A title costs no change of the task's own state.
#[test]
fn a_session_is_called_what_its_agent_says_until_its_person_says_otherwise() {
    let h = Harness::with(&script(&[text("starting")]));
    let session = open(&h, "do the work");
    let task_id = runtime()
        .block_on(h.runtime.snapshot(session))
        .unwrap()
        .task
        .unwrap()
        .id;
    let called = || {
        let reader = h.db.reader().unwrap();
        let record = oath_store::repository::session::get(&reader, session);
        let title = record.unwrap().unwrap().title.unwrap_or_default();
        title.called().map(str::to_owned)
    };
    assert_eq!(called(), None, "nothing was said yet");
    let names = |id: &str, title: &str, version: u64| {
        tool(
            id,
            "task.update",
            serde_json::json!({
                "task_id": task_id.to_string(),
                "expected_task_state_version": version,
                "title": title,
            }),
        )
    };
    let turn = |words: &str, turns: &[serde_json::Value]| {
        let host = h.restart(&script(turns));
        let outcome = runtime()
            .block_on(host.prompt(session, words, Cancellation::new()))
            .expect("the turn ran");
        assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    };
    turn("> see the log\nit times out", &[text("I see")]);
    assert_eq!(called().as_deref(), Some("see the log"));
    turn(
        "go on",
        &[
            names("1", "The login's  timeout", 2),
            names("2", "\u{200B}", 2),
            text("named"),
        ],
    );
    assert_eq!(called().as_deref(), Some("The login's timeout"));
    let state = runtime()
        .block_on(h.runtime.snapshot(session))
        .unwrap()
        .state;
    assert_eq!(state.unwrap().version, 2, "no title moves the task");

    let acts = oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&h.db),
        Arc::clone(&h.writer),
        h.clock.clone() as Arc<dyn oath_core::time::Clock>,
    );
    let person = oath_core::principal::LOCAL_USER;
    acts.set_title(person, session, Some("Mine")).unwrap();
    turn(
        "and on",
        &[names("1", "Something else", 2), text("so it is")],
    );
    assert_eq!(called().as_deref(), Some("Mine"));
    acts.set_title(person, session, None).unwrap();
    assert_eq!(called().as_deref(), Some("Something else"));

    let told: Vec<String> = h
        .all_events()
        .into_iter()
        .filter_map(|envelope| match envelope.payload {
            DomainEvent::SessionTitleSet(set) => Some(format!(
                "{:?} {} -> {}",
                set.given_by,
                set.title.as_deref().unwrap_or("-"),
                set.called.as_deref().unwrap_or("-")
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        told,
        [
            "Prompt see the log -> see the log",
            "Agent The login's timeout -> The login's timeout",
            "Person Mine -> Mine",
            "Agent Something else -> Mine",
            "Person - -> Something else",
        ]
    );
}

#[test]
fn a_completed_task_ends_the_loop_as_task_complete() {
    // TASK_COMPLETE and TURN_COMPLETE share a status and differ in outcome, and
    // the loop reaches the first only because a validated proposal moved the
    // task there — never because the model stopped talking (20).
    let h = Harness::with(&script(&[text("starting")]));
    let session = open(&h, "finish the work");
    let task_id = runtime()
        .block_on(h.runtime.snapshot(session))
        .unwrap()
        .task
        .unwrap()
        .id;

    let finishing = h.restart(&script(&[
        tool(
            "1",
            "task.update",
            serde_json::json!({
                "task_id": task_id.to_string(),
                "expected_task_state_version": 2,
                "status": "COMPLETED"
            }),
        ),
        text("all done"),
    ]));
    let outcome = runtime()
        .block_on(finishing.prompt(session, "finish up", Cancellation::new()))
        .expect("the turn ran");

    assert_eq!(outcome.outcome, LoopOutcome::TaskComplete);
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_eq!(outcome.task_status, TaskStatus::Completed);
}

#[test]
fn a_proposal_that_reaches_for_the_contract_is_rejected() {
    // And 20: a model that can report progress must not be able to redefine the
    // standard its progress is measured against.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "task.update",
            serde_json::json!({
                "task_id": "ignored",
                "expected_task_state_version": 2,
                "objective": "something much easier"
            }),
        ),
        text("I tried"),
    ]));
    let session = open(&h, "the original objective");
    run(&h, session, "get on with it");

    let snapshot = runtime()
        .block_on(h.runtime.snapshot(session))
        .expect("snapshot");
    let task = snapshot.task.unwrap();
    assert_eq!(task.objective, "the original objective");
    assert_eq!(task.contract_version, 1);
    assert_eq!(task.amended_at, None);
    assert_eq!(
        snapshot.state.unwrap().version,
        2,
        "execution state moved only by the runtime's own deterministic update"
    );
    assert_eq!(
        h.event_types(session)
            .iter()
            .filter(|t| *t == "task.state.updated")
            .count(),
        1,
        "only the runtime's own move to RUNNING; the rejected proposal wrote nothing"
    );
}

#[test]
fn a_stale_proposal_is_refused_and_told_why() {
    // Optimistic versioning stops late model output overwriting newer
    // execution state.
    let h = Harness::with(&script(&[text("starting")]));
    let session = open(&h, "work");
    let task_id = runtime()
        .block_on(h.runtime.snapshot(session))
        .unwrap()
        .task
        .unwrap()
        .id;

    let stale = h.restart(&script(&[
        tool(
            "1",
            "task.update",
            serde_json::json!({
                "task_id": task_id.to_string(),
                "expected_task_state_version": 99,
                "status": "RUNNING"
            }),
        ),
        text("my version was stale"),
    ]));
    let outcome = runtime()
        .block_on(stale.prompt(session, "start", Cancellation::new()))
        .expect("the turn ran");

    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    let snapshot = runtime().block_on(stale.snapshot(session)).unwrap();
    assert_eq!(
        snapshot.state.unwrap().version,
        2,
        "the runtime's own move to RUNNING, and nothing from the stale proposal"
    );
    assert_eq!(
        h.event_types(session)
            .iter()
            .filter(|t| *t == "task.state.updated")
            .count(),
        1,
        "only the runtime's own move to RUNNING; the stale proposal wrote nothing"
    );
}

// --------------------------------------------------------------------------------
// Stopping
// --------------------------------------------------------------------------------

#[test]
fn a_model_failure_ends_the_turn_as_failed_and_says_so() {
    // A provider failure is retried on its route twice; with no other route
    // to fall back to, the turn fails and says what the provider said.
    let down = serde_json::json!({ "kind": "FAIL", "class": "PROVIDER_INTERNAL", "message": "upstream is down" });
    let failing = serde_json::json!({ "turns": [down.clone(), down.clone(), down] }).to_string();
    let h = Harness::with(&failing);
    let session = open(&h, "anything");
    let outcome = run(&h, session, "go");

    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert_eq!(outcome.status, TurnStatus::Failed);
    assert!(outcome.failure.unwrap().contains("upstream is down"));

    // The invocation still closed, so a reader can tell a failed call from one
    // that never happened.
    assert!(
        h.event_types(session)
            .contains(&"inference.invocation.completed".to_owned()),
        "an unclosed invocation looks like a crash"
    );
}

// A model's text is published as it arrives, transient, named by its call; text
// from a call whose stream then fails was never an answer, and the message the
// turn completes is the retried call's alone.
#[test]
fn streamed_text_is_published_and_a_failed_streams_text_is_never_the_answer() {
    let partial = serde_json::json!({
        "kind": "PARTIAL_THEN_FAIL",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": "half an ans" }],
        "class": "PROVIDER_INTERNAL",
        "message": "the stream broke"
    });
    let h = Harness::with(&script(&[partial, text("the whole answer")]));
    let mut transient = h.writer.subscribe_transient();
    let session = open(&h, "anything");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);

    let mut by_call: Vec<(oath_core::ids::InvocationId, String)> = Vec::new();
    while let Ok(event) = transient.try_recv() {
        let oath_core::event::TransientEvent::ModelTextDelta(delta) = &*event else {
            continue;
        };
        assert_eq!(delta.session_id, session);
        match by_call
            .iter_mut()
            .find(|(id, _)| *id == delta.invocation_id)
        {
            Some((_, text)) => text.push_str(&delta.text),
            None => by_call.push((delta.invocation_id, delta.text.clone())),
        }
    }
    assert_eq!(
        by_call.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
        ["half an ans", "the whole answer"],
        "each call's text, apart"
    );

    let events = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let messages: Vec<String> = events
        .iter()
        .filter_map(|e| match &e.payload {
            oath_core::event::DomainEvent::AssistantMessageCompleted(m) => match &m.content {
                oath_core::event::ContentRef::Inline { text, .. } => Some(text.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(
        messages,
        ["the whole answer"],
        "the partial text was never final"
    );
    // Nothing transient reached the ledger.
    assert!(
        events
            .iter()
            .all(|e| !e.event_type.as_str().contains("delta"))
    );
}

#[test]
fn a_budget_stop_and_an_authority_stop_survive_a_restart_distinguishably() {
    // Own evaluation plan, which asks for four things about each of a budget
    // stop and an authority refusal: `turn.completed` is the only terminating
    // event, the status is FAILED for both, the outcomes differ from each other
    // and from an ordinary failure, and the values read back from the ledger
    // after a restart. The earlier tests asserted the middle two against an
    // in-memory value and stopped there.
    let looping: Vec<serde_json::Value> = (0..20)
        .map(|i| {
            tool(
                &i.to_string(),
                "inspect.file",
                serde_json::json!({ "path": "src/lib.rs" }),
            )
        })
        .collect();
    let budget = Harness::configured(
        &script(&looping),
        tool_capabilities(),
        TurnLimits {
            resources: oath_core::budget::ResourceLimits {
                max_calls: Some(2),
                ..oath_core::budget::ResourceLimits::default()
            },
            ..TurnLimits::default()
        },
    );
    let budget_session = open(&budget, "loop forever");
    let stopped = run(&budget, budget_session, "keep going");
    assert_eq!(stopped.outcome, LoopOutcome::BudgetExhausted);

    let refusing = || {
        tool(
            "1",
            "exec",
            serde_json::json!({ "argv": ["/bin/sh", "-c", "true"] }),
        )
    };
    let policy = Harness::configured(
        &script(&[refusing(), refusing(), refusing()]),
        vec!["filesystem.read"],
        TurnLimits::default(),
    );
    let policy_session = open(&policy, "run something");
    let blocked = run(&policy, policy_session, "run the tests");
    assert_eq!(blocked.outcome, LoopOutcome::PolicyBlocked);

    // Read back from the ledger by a runtime that did not run either turn.
    for (harness, session, expected) in [
        (&budget, budget_session, LoopOutcome::BudgetExhausted),
        (&policy, policy_session, LoopOutcome::PolicyBlocked),
    ] {
        // A runtime that did not run the turn, reading only what was committed.
        let restarted = harness.restart(&script(&[text("unused")]));
        assert!(
            runtime().block_on(restarted.snapshot(session)).is_ok(),
            "the restarted runtime resolved the session from its records"
        );

        let terminating: Vec<_> = restarted
            .events()
            .read(&EventQuery::for_session(session))
            .expect("read the ledger back")
            .into_iter()
            .filter_map(|envelope| match envelope.payload {
                DomainEvent::TurnCompleted(completed) => Some(completed),
                _ => None,
            })
            .collect();
        assert_eq!(
            terminating.len(),
            1,
            "turn.completed is the only terminating event"
        );
        assert_eq!(terminating[0].outcome, expected);
        assert_eq!(
            terminating[0].status,
            TurnStatus::Failed,
            "both share a status with an ordinary failure"
        );
        assert_ne!(
            terminating[0].outcome,
            LoopOutcome::Failed,
            "and neither shares its outcome"
        );
    }
}

#[test]
fn a_provider_reported_overflow_recompiles_and_retries() {
    // When a provider reports an overflow the estimate did not predict, the
    // loop compacts and recompiles for the same route and retries: it does not
    // treat it as a dead end, nor move to another model for it.
    let overflowing = serde_json::json!({
        "turns": [
            { "kind": "FAIL", "class": "CONTEXT_OVERFLOW", "message": "too many tokens" },
            { "kind": "RESPOND", "finish_reason": "STOP",
              "items": [{ "kind": "ASSISTANT_TEXT", "text": "fitted on the retry" }] }
        ]
    })
    .to_string();
    let h = Harness::with(&overflowing);
    let session = open(&h, "overflow once");
    let outcome = run(&h, session, "go");

    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("fitted on the retry")
    );
    assert_eq!(
        outcome.model_calls, 2,
        "the first overflowed, the second fitted"
    );

    // The retry is a real recompilation, not a bare re-send: two manifests,
    // each under its own decision, the second restricted to the route the
    // first overflowed.
    let compiled = h
        .all_events()
        .into_iter()
        .filter(|envelope| matches!(envelope.payload, DomainEvent::ContextCompiled(_)))
        .count();
    assert_eq!(compiled, 2);
    let routes: Vec<_> = h
        .all_events()
        .into_iter()
        .filter_map(|envelope| match envelope.payload {
            DomainEvent::RouteSelected(selected) => Some(selected),
            _ => None,
        })
        .collect();
    assert_eq!(routes.len(), 2);
    assert_eq!(
        routes[0].selected_deployment_id,
        routes[1].selected_deployment_id
    );
    let second = oath_store::repository::inference::get_route(
        &h.db.reader().unwrap(),
        routes[1].route_decision_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        second.fallback_step,
        Some(oath_core::inference::FallbackStep::SameRoute)
    );

    // And the failed invocation is still closed, so a reader can tell a failed
    // call from one that never happened.
    assert_eq!(
        h.event_types(session)
            .iter()
            .filter(|t| *t == "inference.invocation.completed")
            .count(),
        2
    );
}

#[test]
fn a_retry_names_the_attempt_it_retries_and_why() {
    // Each provider attempt is its own invocation, and a retry is lineage on
    // the new one, never a change to the old one. The overflow retry is the
    // retry this build makes.
    let overflowing = serde_json::json!({
        "turns": [
            { "kind": "FAIL", "class": "CONTEXT_OVERFLOW", "message": "too many tokens" },
            { "kind": "RESPOND", "finish_reason": "STOP",
              "items": [{ "kind": "ASSISTANT_TEXT", "text": "fitted on the retry" }] }
        ]
    })
    .to_string();
    let h = Harness::with(&overflowing);
    let session = open(&h, "overflow once");
    run(&h, session, "go");

    let started: Vec<_> = h
        .all_events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::InferenceInvocationStarted(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(started.len(), 2);
    assert_eq!(started[0].attempt_index, 1);
    assert_eq!(started[0].retry_of_invocation_id, None);
    assert_eq!(started[1].attempt_index, 2);
    assert_eq!(
        started[1].retry_of_invocation_id,
        Some(started[0].invocation_id)
    );
    assert_eq!(
        started[1].retry_reason,
        Some(oath_core::inference::RetryReason::ContextOverflow)
    );

    // The lineage survives storage, on the current-state rows too.
    let reader = h.db.reader().unwrap();
    let first =
        oath_store::repository::inference::get_invocation(&reader, started[0].invocation_id)
            .unwrap()
            .unwrap();
    let second =
        oath_store::repository::inference::get_invocation(&reader, started[1].invocation_id)
            .unwrap()
            .unwrap();
    assert_eq!(first.attempt_index, 1);
    assert_eq!(second.retry_of_invocation_id, Some(first.id));
    assert_eq!(
        second.retry_reason,
        Some(oath_core::inference::RetryReason::ContextOverflow)
    );
    assert_ne!(first.id, second.id, "a new invocation, not a mutated one");
}

#[test]
fn an_iteration_that_is_not_a_retry_starts_a_new_chain() {
    // A tool call's result going back to the model is a new logical inference,
    // not a retry of the one that asked for the tool.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        text("done"),
    ]));
    let session = open(&h, "read");
    run(&h, session, "read");
    for started in h.all_events().into_iter().filter_map(|e| match e.payload {
        DomainEvent::InferenceInvocationStarted(s) => Some(s),
        _ => None,
    }) {
        assert_eq!(started.attempt_index, 1);
        assert_eq!(started.retry_of_invocation_id, None);
    }
}

#[test]
fn an_overflow_that_will_not_fit_gives_up_rather_than_looping() {
    // The design says "retry if budget permits", not "retry forever". Compacted
    // once on its route; an overflow after that gives the route up for a larger
    // one, and with none the turn fails.
    let always = serde_json::json!({
        "turns": (0..8).map(|_| serde_json::json!({
            "kind": "FAIL", "class": "CONTEXT_OVERFLOW", "message": "still too many"
        })).collect::<Vec<_>>()
    })
    .to_string();
    let h = Harness::with(&always);
    let session = open(&h, "always overflow");
    let outcome = run(&h, session, "go");

    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let failure = outcome.failure.unwrap();
    assert!(
        // Each attempt named by its class.
        failure.contains("still too many") && failure.contains("CONTEXT_OVERFLOW"),
        "the failure names the provider's own reason: {failure}"
    );
    assert_eq!(
        outcome.model_calls, 2,
        "the original attempt, and one compacted"
    );
}

#[test]
fn a_runaway_loop_stops_on_its_budget() {
    // "The runtime must bound runaway loops": "Do not silently burn
    // unlimited budget."
    let never_finishes: Vec<serde_json::Value> = (0..20)
        .map(|i| {
            tool(
                &i.to_string(),
                "inspect.file",
                serde_json::json!({ "path": "src/lib.rs" }),
            )
        })
        .collect();
    let h = Harness::configured(
        &script(&never_finishes),
        tool_capabilities(),
        TurnLimits {
            resources: oath_core::budget::ResourceLimits {
                max_calls: Some(3),
                ..oath_core::budget::ResourceLimits::default()
            },
            ..TurnLimits::default()
        },
    );
    let session = open(&h, "loop forever");
    let outcome = run(&h, session, "keep going");

    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted);
    assert_eq!(outcome.status, TurnStatus::Failed);
    assert_ne!(outcome.outcome, LoopOutcome::Failed);
    assert_eq!(outcome.model_calls, 3);
    assert!(outcome.failure.unwrap().contains("model calls"));
    // Its end names the bound, for whoever reads no words.
    let ending = (h.all_events().into_iter())
        .find_map(|event| match event.payload {
            DomainEvent::TurnCompleted(completed) => completed.ending,
            _ => None,
        })
        .unwrap();
    assert_eq!(
        ending.bound,
        Some(oath_core::session::TurnBound::ModelCalls)
    );
}

// A person's turn stopped at a limit their `[turn]` sets says how to go on and
// which key raises it; one an embedding or an evaluation set says only what
// stopped it, since no key of the person's changes that.
#[test]
fn a_turn_stopped_at_a_persons_limit_says_how_to_go_on_and_which_key_raises_it() {
    let never_finishes: Vec<serde_json::Value> = (0..6)
        .map(|i| {
            tool(
                &i.to_string(),
                "inspect.file",
                serde_json::json!({ "path": "src/lib.rs" }),
            )
        })
        .collect();
    for from_settings in [true, false] {
        let h = Harness::limited(
            &script(&never_finishes),
            tool_capabilities(),
            TurnLimits {
                resources: oath_core::budget::ResourceLimits {
                    max_calls: Some(2),
                    ..oath_core::budget::ResourceLimits::default()
                },
                ..TurnLimits::default()
            },
            from_settings,
        );
        let session = open(&h, "loop");
        let outcome = run(&h, session, "keep going");
        assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted);
        let failure = outcome.failure.unwrap();
        assert!(
            failure.starts_with("model calls reached its limit of 2 at 2"),
            "{failure}"
        );
        assert_eq!(
            failure.contains("send another prompt to go on, or raise `[turn] max_model_calls`"),
            from_settings,
            "{failure}"
        );
    }
}

#[test]
fn repeating_the_same_call_without_progress_stops() {
    // 20 "no task-state delta across N iterations", with a tool that succeeds
    // every time and changes nothing.
    let repeated: Vec<serde_json::Value> = (0..20)
        .map(|i| {
            tool(
                &i.to_string(),
                "inspect.search",
                serde_json::json!({ "query": "add" }),
            )
        })
        .collect();
    let h = Harness::configured(
        &script(&repeated),
        vec!["filesystem.read"],
        TurnLimits {
            max_no_progress_iterations: Some(2),
            ..TurnLimits::default()
        },
    );
    let session = open(&h, "spin");
    let outcome = run(&h, session, "search repeatedly");

    // The first read is progress, since its observation is new; each read
    // after it shows what the last did, which is not. A watched turn has no
    // model-call ceiling to stop it first, so it stops on the no-progress
    // bound, after the two reads that changed nothing.
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted);
    assert_eq!(outcome.model_calls, 3);
    let failure = outcome.failure.expect("why it stopped");
    assert!(
        failure.contains("iterations without progress reached its limit of 2"),
        "{failure}"
    );
}

// Halfway to the no-progress bound the host tells the model so, in the next
// call and that call alone, before the bound stops the turn; progress starts
// the count, and the note with it, again.
#[test]
fn a_turn_without_progress_is_told_to_reassess_once_at_half_its_bound() {
    let search = |i: usize, query: &str| {
        tool(
            &i.to_string(),
            "inspect.search",
            serde_json::json!({ "query": query }),
        )
    };
    // Six searches for one thing, the first new and five not; then another
    // thing, new, and the same search again until the bound stops it.
    let mut turns: Vec<serde_json::Value> = (0..6).map(|i| search(i, "add")).collect();
    turns.extend((6..30).map(|i| search(i, "sub")));
    let h = Harness::configured(
        &script(&turns),
        vec!["filesystem.read"],
        TurnLimits::default(),
    );
    let session = open(&h, "spin");
    let outcome = run(&h, session, "search repeatedly");
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted);

    // The first search is progress and so is the seventh; the fourth that
    // changed nothing after each is half the bound of eight, so the sixth
    // call and the twelfth carry the note, and no other; the fifteenth, the
    // eighth search in a row that changed nothing, is the last.
    let half = oath_runtime::budget::NO_PROGRESS_ITERATIONS / 2;
    assert_eq!(half, 4);
    assert_eq!(outcome.model_calls, 15);
    let noted: Vec<usize> = compiled_sources(&h, outcome.turn_id)
        .iter()
        .enumerate()
        .filter(|(_, sources)| sources.iter().any(|s| s == "host.no_progress"))
        .map(|(call, _)| call + 1)
        .collect();
    assert_eq!(noted, vec![6, 12]);
    assert!(
        oath_runtime::turn::reassess_observation(4, 8)
            .starts_with("No progress for 4 iterations: no call returned anything new"),
        "the note says what progress is here"
    );
    assert!(oath_runtime::turn::reassess_observation(4, 8).contains("At 8 the turn stops"));
}

/// Which of `turn`'s model calls, counted from one, carried a fragment from
/// `source`.
fn calls_noting(harness: &Harness, turn: oath_core::ids::TurnId, source: &str) -> Vec<usize> {
    compiled_sources(harness, turn)
        .iter()
        .enumerate()
        .filter(|(_, sources)| sources.iter().any(|s| s == source))
        .map(|(call, _)| call + 1)
        .collect()
}

fn read_lib(i: usize) -> serde_json::Value {
    tool(
        &i.to_string(),
        "inspect.file",
        serde_json::json!({ "path": "src/lib.rs" }),
    )
}

// A tool call past the turn's tool-call limit is refused unrun, and the model is
// given one last call, offered no tools and told why, to say where it stopped:
// the turn ends stopped by the limit, with that answer. It was told when one
// call was left.
#[test]
fn a_turn_past_its_tool_call_limit_is_given_a_last_call_to_say_where_it_stopped() {
    let said = "I read src/lib.rs twice; the fix to add is still to do.";
    let h = Harness::configured(
        &script(&[read_lib(0), read_lib(1), read_lib(2), text(said)]),
        tool_capabilities(),
        TurnLimits {
            max_tool_calls: Some(2),
            ..TurnLimits::default()
        },
    );
    let session = open(&h, "fix add");
    let outcome = run(&h, session, "fix add");
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    let failure = outcome.failure.as_deref().unwrap();
    assert!(
        failure.contains("tool calls reached its limit of 2"),
        "{failure}"
    );
    assert_eq!(outcome.model_calls, 4);
    assert_eq!(outcome.tool_calls, 2);
    assert_eq!(outcome.assistant_message.as_deref(), Some(said));
    assert_eq!(
        requested_tools(&h, session),
        ["inspect.file", "inspect.file"],
        "the third was never run"
    );
    assert_eq!(calls_noting(&h, outcome.turn_id, "host.tool_limit"), [2, 4]);
    assert!(
        oath_runtime::turn::tool_limit_observation(2)
            .starts_with("This turn's limit of 2 tool calls is reached: no more tools run"),
    );
    assert!(oath_runtime::turn::one_tool_left_observation(2).starts_with("One tool call is left"));
}

// The turn's last call past its tool-call limit is made though the iteration
// whose calls the limit refused made no progress, which the no-progress bound
// would otherwise have stopped the turn at; and it carries the one note that the
// limit is reached, not also the last-model-call note it would contradict.
#[test]
fn a_turns_last_call_past_its_tool_call_limit_is_kept_from_the_no_progress_bound() {
    let said = "I read src/lib.rs; nothing changed since.";
    let h = Harness::configured(
        &script(&[read_lib(0), read_lib(1), read_lib(2), text(said)]),
        tool_capabilities(),
        TurnLimits {
            max_tool_calls: Some(2),
            max_no_progress_iterations: Some(2),
            resources: oath_core::budget::ResourceLimits {
                max_calls: Some(4),
                ..oath_core::budget::ResourceLimits::default()
            },
        },
    );
    let session = open(&h, "look");
    let outcome = run(&h, session, "look");
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    let failure = outcome.failure.as_deref().unwrap();
    assert!(
        failure.contains("tool calls reached its limit of 2"),
        "{failure}"
    );
    assert_eq!(outcome.model_calls, 4);
    assert_eq!(outcome.assistant_message.as_deref(), Some(said));
    assert_eq!(calls_noting(&h, outcome.turn_id, "host.tool_limit"), [2, 4]);
    assert!(
        calls_noting(&h, outcome.turn_id, "host.model_call_limit").is_empty(),
        "the last call is told the tool-call limit is reached, and only that"
    );
}

// A model that answers within its tool-call limit ends its turn as before; it
// was told once that one call was left, and nothing more.
#[test]
fn a_turn_that_answers_within_its_tool_call_limit_completes_told_once_that_one_was_left() {
    let h = Harness::configured(
        &script(&[read_lib(0), read_lib(1), text("done")]),
        tool_capabilities(),
        TurnLimits {
            max_tool_calls: Some(2),
            ..TurnLimits::default()
        },
    );
    let session = open(&h, "look");
    let outcome = run(&h, session, "look");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    assert_eq!(outcome.model_calls, 3);
    assert_eq!(calls_noting(&h, outcome.turn_id, "host.tool_limit"), [2]);
}

// Several calls in one answer: those the limit admits run, the rest are refused
// unrun, each answered, and the next call is the turn's last.
#[test]
fn the_calls_of_one_answer_past_the_tool_call_limit_are_refused_and_the_rest_run() {
    let h = Harness::configured(
        &script(&[
            tools(&[
                (
                    "1",
                    "inspect.file",
                    serde_json::json!({ "path": "src/lib.rs" }),
                ),
                ("2", "inspect.search", serde_json::json!({ "query": "add" })),
                (
                    "3",
                    "inspect.file",
                    serde_json::json!({ "path": "src/lib.rs" }),
                ),
            ]),
            text("partly read"),
        ]),
        tool_capabilities(),
        TurnLimits {
            max_tool_calls: Some(2),
            ..TurnLimits::default()
        },
    );
    let session = open(&h, "look");
    let outcome = run(&h, session, "look");
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    assert_eq!(
        requested_tools(&h, session),
        ["inspect.file", "inspect.search"]
    );
    assert_eq!(outcome.assistant_message.as_deref(), Some("partly read"));
    assert_eq!(outcome.model_calls, 2);
    assert_eq!(calls_noting(&h, outcome.turn_id, "host.tool_limit"), [2]);
}

// The last call past the tool-call limit is made only where every other limit
// admits it; where the model-call limit does not, the turn ends there, still
// stopped by the tool-call limit, which is what ended its work. The call that
// was the turn's last was told so.
#[test]
fn a_turn_past_its_tool_call_limit_with_no_model_call_left_ends_stopped_by_that_limit() {
    let h = Harness::configured(
        &script(&[read_lib(0), read_lib(1), read_lib(2), text("unreached")]),
        tool_capabilities(),
        TurnLimits {
            max_tool_calls: Some(2),
            resources: oath_core::budget::ResourceLimits {
                max_calls: Some(3),
                ..oath_core::budget::ResourceLimits::default()
            },
            ..TurnLimits::default()
        },
    );
    let session = open(&h, "look");
    let outcome = run(&h, session, "look");
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    let failure = outcome.failure.as_deref().unwrap();
    assert!(
        failure.contains("tool calls reached its limit of 2"),
        "{failure}"
    );
    assert_eq!(outcome.model_calls, 3);
    assert_eq!(
        calls_noting(&h, outcome.turn_id, "host.model_call_limit"),
        [3]
    );
}

// The turn's last model call is told so, once, so the model can answer with
// what it calls, or instead; no call is added past the limit.
#[test]
fn a_turns_last_model_call_is_told_it_is_the_last() {
    let h = Harness::configured(
        &script(&[read_lib(0), read_lib(1), text("unreached")]),
        tool_capabilities(),
        TurnLimits {
            resources: oath_core::budget::ResourceLimits {
                max_calls: Some(2),
                ..oath_core::budget::ResourceLimits::default()
            },
            ..TurnLimits::default()
        },
    );
    let session = open(&h, "look");
    let outcome = run(&h, session, "look");
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    assert!(
        outcome
            .failure
            .as_deref()
            .unwrap()
            .contains("model calls reached its limit of 2")
    );
    assert_eq!(outcome.model_calls, 2);
    assert_eq!(
        calls_noting(&h, outcome.turn_id, "host.model_call_limit"),
        [2]
    );
    assert!(
        oath_runtime::turn::last_model_call_observation(2)
            .starts_with("This is the last of this turn's 2 model calls")
    );
}

#[test]
fn a_task_update_that_changes_nothing_is_not_progress() {
    // "No task-state delta across N iterations": a proposal the host validates
    // and finds changes nothing is no delta, so a model repeating one cannot
    // keep a turn that has no call limit going. A real task ended on such a
    // repeat (27d69df).
    let h = Harness::with(&script(&[text("starting")]));
    let session = open(&h, "do the work");
    let task_id = runtime()
        .block_on(h.runtime.snapshot(session))
        .unwrap()
        .task
        .unwrap()
        .id;
    let update = |id: &str, version: u64| {
        tool(
            id,
            "task.update",
            serde_json::json!({
                "task_id": task_id.to_string(),
                "expected_task_state_version": version,
                "current": ["reading the failing test"]
            }),
        )
    };
    // The first changes the state, to version 3; each after it says the same
    // of version 3 and changes nothing. The script runs out long after the
    // bound would stop it, with an answer that would end the turn.
    let mut turns = vec![update("0", 2)];
    turns.extend((1..=20).map(|i| update(&i.to_string(), 3)));
    turns.push(text("done"));
    let repeating = h.restart(&script(&turns));
    let outcome = runtime()
        .block_on(repeating.prompt(session, "get started", Cancellation::new()))
        .expect("the turn ran");

    // A watched turn has no call limit; the no-progress bound, eight by
    // default, stops it after the change and eight repeats of it.
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    assert_eq!(
        outcome.model_calls,
        1 + u64::from(oath_runtime::budget::NO_PROGRESS_ITERATIONS)
    );
    let failure = outcome.failure.expect("why it stopped");
    assert!(
        failure.contains("iterations without progress reached its limit of 8"),
        "{failure}"
    );
    let state = runtime()
        .block_on(repeating.snapshot(session))
        .unwrap()
        .state
        .unwrap();
    assert_eq!(state.version, 3, "the repeats recorded no change");
}

#[test]
fn a_cancelled_turn_stops_and_says_it_was_cancelled() {
    // Cancellation is durable. It is not a failure and not a budget stop.
    let h = Harness::with(&script(&[text("never reached")]));
    let session = open(&h, "anything");

    let cancellation = Cancellation::new();
    cancellation.cancel();
    let outcome = runtime()
        .block_on(h.runtime.prompt(session, "go", cancellation))
        .expect("the turn ran");

    assert_eq!(outcome.outcome, LoopOutcome::Cancelled);
    assert_eq!(outcome.status, TurnStatus::Cancelled);
    assert_eq!(outcome.model_calls, 0);

    let completed = h
        .all_events()
        .into_iter()
        .find_map(|envelope| match envelope.payload {
            DomainEvent::TurnCompleted(completed) => Some(completed),
            _ => None,
        })
        .expect("the turn completed");
    assert_eq!(completed.outcome, LoopOutcome::Cancelled);
}

#[test]
fn a_model_refusal_ends_the_turn_and_is_not_a_failure() {
    // A provider may decline *within* a response it still returns. A refusal is
    // not an availability failure, so the turn must not look like one — and it
    // is not a harness action either, so nothing is dispatched. The previous
    // test for this asserted only that two enum variants differ, which held
    // whether or not the loop had a refusal branch.
    let refusing = serde_json::json!({
        "turns": [{
            "kind": "RESPOND",
            "finish_reason": "REFUSAL",
            "items": [{ "kind": "REFUSAL", "message": "I will not write that" }]
        }]
    })
    .to_string();
    let h = Harness::with(&refusing);
    let session = open(&h, "ask for something refused");
    let outcome = run(&h, session, "do the thing");

    // `REFUSED`, not `TURN_COMPLETE`: a turn that stopped because the model
    // declined is not the same event as a turn that answered, the three
    // outcomes a reader needs apart.
    assert_eq!(outcome.outcome, LoopOutcome::Refused);
    assert_eq!(
        outcome.status,
        TurnStatus::Completed,
        "the provider answered and the loop did its job; nothing malfunctioned"
    );
    assert_ne!(
        outcome.outcome,
        LoopOutcome::Failed,
        "a refusal is not a failure"
    );
    assert_ne!(
        outcome.outcome,
        LoopOutcome::PolicyBlocked,
        "nor is it this host's authority refusing something"
    );
    assert_eq!(outcome.tool_calls, 0, "a refusal dispatches nothing");
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("I will not write that"),
        "and the user is told what the model said"
    );
    assert!(outcome.failure.is_none());
    assert_eq!(
        outcome.task_status,
        TaskStatus::Running,
        "a refusal leaves the task unsatisfied rather than completing it"
    );
}

#[test]
fn a_refusal_after_a_tool_call_ends_the_turn_refused_and_the_call_is_not_run() {
    // A provider may stop a model after it asked for a tool, and says of such a
    // call that it is not to be run: a refusal is the one signal that should
    // stop an effect. The turn is refused, as any other, and not failed.
    let stopped = serde_json::json!({
        "turns": [{
            "kind": "RESPOND",
            "finish_reason": "REFUSAL",
            "items": [
                { "kind": "ASSISTANT_TEXT", "text": "First, " },
                { "kind": "TOOL_CALL", "call_id": "call_1", "name": "inspect.file",
                  "arguments": "{\"path\":\"README.md\"}" },
                { "kind": "REFUSAL", "message": "I will not do that" }
            ]
        }]
    })
    .to_string();
    let h = Harness::with(&stopped);
    let session = open(&h, "ask for something declined part way");
    let outcome = run(&h, session, "do the thing");

    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_eq!(outcome.outcome, LoopOutcome::Refused);
    assert_eq!(outcome.tool_calls, 0, "the call it asked for is not run");
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("I will not do that"),
        "and what it had written is no answer"
    );
}

#[test]
fn a_turn_cancelled_after_it_starts_stops_and_records_it() {
    // The pre-turn case exits at the first check and never opens an invocation;
    // this one runs a full iteration first, so it exercises the branch that
    // cancels an in-flight invocation. Deterministic because the signal counts
    // the loop's own checks rather than racing a wall clock.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        text("never reached"),
    ]));
    let session = open(&h, "start then stop");

    // Two checks pass — the top of the first iteration, then the one taken
    // immediately after `inference.invocation.started` — so the third fires
    // exactly where an invocation is in flight. That is the branch that asks the
    // adapter to cancel and closes the invocation as CANCELLED.
    let outcome = runtime()
        .block_on(h.runtime.prompt(session, "go", Cancellation::after(2)))
        .expect("the turn ran");

    assert_eq!(outcome.outcome, LoopOutcome::Cancelled);
    assert_eq!(outcome.status, TurnStatus::Cancelled);
    assert_eq!(outcome.model_calls, 1, "one invocation was opened");
    assert_eq!(
        outcome.tool_calls, 0,
        "and cancelled before it produced work"
    );

    // Provider abstraction: partial output is not treated as final, so the
    // invocation is CANCELLED rather than COMPLETED.
    let reader = h.db.reader().unwrap();
    let invocation = h
        .all_events()
        .into_iter()
        .find_map(|envelope| match envelope.payload {
            DomainEvent::InferenceInvocationStarted(started) => Some(started.invocation_id),
            _ => None,
        })
        .expect("an invocation was opened");
    let stored = oath_store::repository::inference::get_invocation(&reader, invocation)
        .unwrap()
        .expect("the invocation was recorded");
    assert_eq!(
        stored.status,
        oath_core::inference::InvocationStatus::Cancelled
    );

    // Cancellation is durable: the terminating event says so.
    let completed = h
        .all_events()
        .into_iter()
        .find_map(|envelope| match envelope.payload {
            DomainEvent::TurnCompleted(completed) => Some(completed),
            _ => None,
        })
        .expect("the turn completed");
    assert_eq!(completed.outcome, LoopOutcome::Cancelled);
    assert_eq!(completed.status, TurnStatus::Cancelled);
}

#[test]
fn an_instruction_no_route_can_hold_is_refused_before_any_model_is_called() {
    // Routing sees the pre-route demand, so a request that cannot fit any window
    // is eliminated by the hard filter rather than compiled and sent.
    let h = Harness::with(&script(&[text("unreachable")]));
    let session = open(&h, "anything");
    // The scripted model's window is 128k tokens at four characters a token.
    let enormous = "x".repeat(2_000_000);
    let outcome = run(&h, session, &enormous);

    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let failure = outcome.failure.unwrap();
    assert!(
        failure.contains("no deployment satisfies"),
        "the hard filter caught it: {failure}"
    );
    assert_eq!(
        outcome.model_calls, 0,
        "no model was called with a bad context"
    );

    // And the oversized instruction still reached the ledger, as an artifact
    // rather than inline.
    let message = h
        .all_events()
        .into_iter()
        .find_map(|envelope| match envelope.payload {
            DomainEvent::UserMessageReceived(message) => Some(message.content),
            _ => None,
        })
        .expect("the message was recorded");
    assert!(
        message.artifact_id().is_some(),
        "two million characters do not belong in a payload"
    );
}

#[test]
fn mandatory_context_that_does_not_fit_the_input_budget_fails_rather_than_being_dropped() {
    // And 13: never silently omit current user intent or safety policy. This is
    // the gap between the router's hard filter — which checks the window
    // against the output reserve — and the compiler's input budget, which also
    // holds back provider overhead and room for tool results. An instruction
    // that lands in that gap passes routing and cannot be compiled.
    let h = Harness::with(&script(&[text("unreachable")]));
    let session = open(&h, "anything");

    let window = 128_000u64;
    let reserve = oath_cognition::context::demand::DEFAULT_EXPECTED_OUTPUT_TOKENS;
    let input_budget = window
        - reserve
        - oath_cognition::context::compile::PROVIDER_OVERHEAD_TOKENS
        - oath_cognition::context::compile::TOOL_RESERVE_TOKENS;
    // Above the input budget, below what the hard filter rejects.
    let tokens = input_budget + 400;
    assert!(
        tokens + reserve < window,
        "the router must admit this route"
    );
    let instruction = "x".repeat((tokens * 4) as usize);

    let outcome = run(&h, session, &instruction);

    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let failure = outcome.failure.unwrap();
    assert!(
        failure.contains("mandatory context"),
        "the compiler's condition is the one reported: {failure}"
    );
    assert!(
        failure.contains("no other route was available"),
        "and it says reconsideration was tried: {failure}"
    );
    assert_eq!(outcome.model_calls, 0);

    // The route was still selected and recorded before compilation refused it,
    // which is what makes the sequence auditable.
    let types = h.event_types(session);
    assert!(types.contains(&"inference.route.selected".to_owned()));
    assert!(types.contains(&"context.compilation.started".to_owned()));
    assert!(!types.contains(&"context.compiled".to_owned()));
}

// --------------------------------------------------------------------------------
// Durability
// --------------------------------------------------------------------------------

#[test]
fn a_restarted_process_resumes_the_same_session() {
    // The second half acceptance scenario: "restart process, inspect durable
    // task/events". The new runtime mints new object identities for anything it
    // creates, so if it did not resolve the session's own principal, agent, and
    // workspace from the records, its grants would name the wrong subject and
    // every tool call would be refused.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        text("first turn"),
    ]));
    let session = open(&h, "two turns of work");
    let first = run(&h, session, "read the file");
    assert_eq!(first.tool_calls, 1);

    let restarted = h.restart(&script(&[
        tool(
            "2",
            "patch",
            serde_json::json!({
                "path": "src/lib.rs",
                "operations": [{ "op": "REPLACE_RANGE", "first_line": 2,
                                 "last_line": 2, "content": "    a + b" }]
            }),
        ),
        text("second turn"),
    ]));
    let second = runtime()
        .block_on(restarted.prompt(session, "now fix it", Cancellation::new()))
        .expect("the second turn ran");

    assert_eq!(second.outcome, LoopOutcome::TurnComplete);
    assert_eq!(second.tool_calls, 1, "authority survived the restart");
    assert!(h.workspace_file("src/lib.rs").contains("a + b"));

    // The whole history is one session's, across both processes.
    let types = h.event_types(session);
    assert_eq!(types.iter().filter(|t| *t == "turn.started").count(), 2);
    assert_eq!(types.iter().filter(|t| *t == "turn.completed").count(), 2);

    let snapshot = runtime().block_on(restarted.snapshot(session)).unwrap();
    assert_eq!(snapshot.task.unwrap().objective, "two turns of work");
}

#[test]
fn the_transcript_is_read_back_from_the_ledger() {
    // And the first non-negotiable invariant: the transcript is a projection,
    // not state the runtime carries. A restarted process sees the earlier turn
    // because it reads the events, not because it remembered.
    let h = Harness::with(&script(&[text("the first answer")]));
    let session = open(&h, "converse");
    run(&h, session, "the first question");

    let restarted = h.restart(&script(&[text("the second answer")]));
    runtime()
        .block_on(restarted.prompt(session, "the second question", Cancellation::new()))
        .expect("second turn");

    let tail = oath_runtime::situation::transcript_tail(
        &oath_store::SqliteEventStore::from_writer(&h.writer),
        session,
        None,
    )
    .expect("read the tail");
    let said: Vec<&str> = tail.iter().map(|entry| entry.text.as_str()).collect();
    assert_eq!(
        said,
        vec![
            "the first question",
            "the first answer",
            "the second question",
            "the second answer"
        ]
    );
}

#[test]
fn an_ambiguous_effect_is_recorded_unknown_and_left_for_recovery() {
    // An externally ambiguous outcome must not be flattened into failure. A
    // timed-out `exec` is exactly that: the sandbox is ended, but the command
    // may already have done some or all of its work. `FAILED` promises "the
    // effect definitely did not happen", which the runtime cannot know.
    //
    // An unsettled operation is what recovery scans for, so recording it
    // correctly is the difference between a reconcilable record and a lie.
    let h = Harness::with(&script(&[
        tool(
            "1",
            "exec",
            serde_json::json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "echo where it stopped >&2; head -c 70000 /dev/zero; sleep 30"
                ],
                "timeout_ms": 1_000
            }),
        ),
        text("that took too long"),
    ]));
    let session = open(&h, "run something slow");
    let outcome = run(&h, session, "run it");

    // Intent was journaled before the effect (20): three events, not one, and
    // the operation was marked STARTED before the child ran.
    let events = h.all_events();
    for expected in [
        "tool.call.requested",
        "operation.authorized",
        "operation.started",
        "operation.dispatched",
        "operation.unknown",
    ] {
        assert!(
            events
                .iter()
                .any(|e| e.event_type == EventType::new(expected).unwrap()),
            "missing {expected}"
        );
    }

    // A timeout is ambiguous, not a definite failure, so it is recorded by an
    // event of its own.
    assert!(
        !events
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::OperationFailed(_))),
        "never recorded as a failure"
    );
    // The output it printed before it was stopped is stored, and its ending
    // declares it, so nothing collects what it names.
    let ending = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::OperationUnknown(_)))
        .expect("the operation reported an outcome");
    assert!(
        !ending.artifact_refs.is_empty(),
        "its output's artifact is declared: {ending:?}"
    );
    let unknown = events
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::OperationUnknown(unknown) => Some(unknown),
            _ => None,
        })
        .expect("the operation reported an outcome");
    assert!(unknown.reason.contains("timed out"), "{}", unknown.reason);
    // What it printed before it was stopped goes with its outcome, so the model
    // sees where it stopped; an outcome left unknown keeps its reason, which
    // says it.
    assert!(
        unknown
            .reason
            .contains("/bin/sh was stopped at its timeout of 1000ms"),
        "{}",
        unknown.reason
    );
    assert!(
        unknown.reason.contains("where it stopped"),
        "{}",
        unknown.reason
    );

    let reader = h.db.reader().unwrap();
    let unsettled = oath_store::repository::operation::list_unsettled(&reader).unwrap();
    assert_eq!(
        unsettled.len(),
        1,
        "an ambiguous outcome stays unsettled so recovery can find it"
    );
    assert!(unsettled[0].status.is_ambiguous());
    assert!(!unsettled[0].status.is_settled());
    // And it is never blindly retried: a host that finds it at start leaves it
    // for a person.
    assert_eq!(
        oath_core::operation::settle_at_start(
            unsettled[0].status,
            unsettled[0].dispatched_at.is_some(),
            unsettled[0].recovery_strategy,
            false,
            oath_core::operation::Evidence::Nothing,
        ),
        oath_core::operation::Settlement::Leave
    );

    // The turn still ends properly: an ambiguous tool result is fed back, not
    // raised (20).
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
}

#[test]
fn a_result_with_two_structured_outputs_fails_the_turn_rather_than_choosing_one() {
    // An invocation requests at most one schema, so a result with two
    // structured items is a normalization failure and not an ambiguity for the
    // loop to resolve. `action::interpret` refuses it; this is the other half,
    // that the refusal actually stops the turn instead of the loop carrying on
    // with an empty interpretation.
    //
    // A failed turn, not a host failure: the host did its job and the provider
    // answered (`crates/runtime/src/error.rs`).
    let two = serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [
            { "kind": "STRUCTURED_OUTPUT", "value": { "answer": "first" } },
            { "kind": "STRUCTURED_OUTPUT", "value": { "answer": "second" } }
        ]
    });
    let h = Harness::with(&script(&[two]));
    let session = open(&h, "answer a schema");
    let outcome = run(&h, session, "produce the deliverable");

    assert_eq!(outcome.status, TurnStatus::Failed);
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert!(
        outcome
            .failure
            .as_deref()
            .is_some_and(|failure| failure.contains("structured output")),
        "and says which shape it refused: {:?}",
        outcome.failure
    );
    assert!(
        outcome.assistant_message.is_none(),
        "nothing was interpreted out of a result that could not be read"
    );
}

// --------------------------------------------------------------------------------
// Denial as a task constraint
// --------------------------------------------------------------------------------

#[test]
fn a_policy_denial_met_mid_turn_becomes_a_binding_constraint_the_next_compilation_carries() {
    // Denial becomes a temporary task constraint. The broker records it; the
    // loop, which holds `TaskState`, brings it into force; and every
    // compilation after that carries it at task-state priority, so the model is
    // told the effect is off limits and not merely that one tool call failed.
    use oath_core::capability::{
        GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
        ResourceMatch,
    };
    use oath_core::event::{NewEvent, PolicyRuleCreated, StreamRef};
    use oath_core::task::{TaskConstraintKind, TaskStateField};
    use oath_store::StateMutation;
    use oath_store::repository::{constraint, inference, session as session_repo, task};

    let h = Harness::with(&script(&[
        tool(
            "1",
            "patch",
            serde_json::json!({
                "path": "src/lib.rs",
                "operations": [{ "op": "REPLACE_RANGE", "first_line": 2,
                                 "last_line": 2, "content": "    a + b" }]
            }),
        ),
        text("the write was refused"),
    ]));
    let deny = PolicyRule {
        id: oath_core::ids::PolicyRuleId::generate(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Deny,
        matcher: PolicyMatcher::Capability {
            capability: "filesystem.write".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: Timestamp::UNIX_EPOCH,
        revoked_at: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                Timestamp::UNIX_EPOCH,
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&deny)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(deny.clone()))],
        )
        .expect("rule");

    let session = open(&h, "fix add()");
    run(&h, session, "fix add()");
    assert!(
        h.workspace_file("src/lib.rs").contains("a - b"),
        "the host grant did not survive the denying rule"
    );

    let reader = h.db.reader().unwrap();
    let task_id = session_repo::get(&reader, session)
        .unwrap()
        .unwrap()
        .current_task_id
        .expect("a task in focus");
    let recorded = constraint::list_for_task(&reader, task_id).unwrap();
    assert_eq!(recorded.len(), 1, "one constraint for one denied effect");
    let binding = &recorded[0];
    assert_eq!(binding.kind, TaskConstraintKind::Prohibition);
    assert!(binding.content.contains(&deny.id.to_string()));
    assert_eq!(
        task::get_state(&reader, task_id)
            .unwrap()
            .unwrap()
            .active_constraint_ids,
        vec![binding.id],
        "brought into force in TaskState, not left as a record"
    );
    assert!(
        h.all_events().iter().any(|e| matches!(
            &e.payload,
            DomainEvent::TaskStateUpdated(u) if u.changed.contains(&TaskStateField::ActiveConstraintIds)
        )),
        "through an ordinary task.state.updated"
    );
    assert!(
        h.all_events().iter().any(|e| matches!(
            &e.payload,
            DomainEvent::CapabilityDenied(d) if d.reason == oath_core::capability::DenialReason::PolicyDenied { rule_id: deny.id }
        )),
        "and the refusal itself is in the ledger"
    );

    // The compilation for the model's second response carries it.
    let turn = session_repo::list_turns(&reader, session).unwrap()[0].id;
    let manifests = inference::list_manifests_for_turn(&reader, turn).unwrap();
    let last = manifests.last().expect("at least one compilation");
    // A manifest records the optional cap it was compiled under and every kept
    // fragment's class, and the constraints are kept as mandatory anchors.
    assert!(
        last.optional_budget
            .is_some_and(|cap| cap <= last.input_budget)
    );
    assert!(last.selected_fragments.iter().all(|f| f.priority.is_some()));
    assert!(
        last.selected_fragments
            .iter()
            .filter(|f| f.source_ref.ends_with("/constraints"))
            .all(|f| f.reason.starts_with("mandatory: P2 anchors"))
    );
    assert!(
        last.selected_fragments
            .iter()
            .any(|f| f.source_ref.ends_with("/constraints")),
        "{:?}",
        last.selected_fragments
            .iter()
            .map(|f| &f.source_ref)
            .collect::<Vec<_>>()
    );
}

// A turn's token ceilings decide a call before it is made. A ceiling recorded
// only after a call returns would let the first call spend past it; here the
// first call's own input passes the ceiling, so no invocation starts and
// nothing is spent.
#[test]
fn a_call_whose_input_passes_the_turns_ceiling_is_never_started() {
    let harness = Harness::configured(
        &script(&[text("never asked")]),
        tool_capabilities(),
        TurnLimits {
            resources: oath_core::budget::ResourceLimits {
                max_input_tokens: Some(1),
                ..oath_core::budget::ResourceLimits::default()
            },
            ..TurnLimits::default()
        },
    );
    let session = open(&harness, "stay small");
    let stopped = run(&harness, session, "say something");
    assert_eq!(stopped.outcome, LoopOutcome::BudgetExhausted);
    let started = harness
        .all_events()
        .into_iter()
        .filter(|envelope| {
            envelope.session_id == Some(session)
                && matches!(envelope.payload, DomainEvent::InferenceInvocationStarted(_))
        })
        .count();
    assert_eq!(started, 0, "the refused call was never started");
}

// --------------------------------------------------------------------------------
// Answers the loop cannot take
// --------------------------------------------------------------------------------

/// A scripted answer of `items` the provider stopped for `finish`.
fn finished(finish: &str, items: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "finish_reason": finish, "items": items })
}

/// An answer cut off at its output limit holding `items`.
fn cut_off(items: serde_json::Value) -> serde_json::Value {
    finished("LENGTH", items)
}

/// Each assistant message of `session`, as whether it was marked cut off.
fn messages_cut_off(harness: &Harness, session: SessionId) -> Vec<bool> {
    harness
        .all_events()
        .into_iter()
        .filter(|envelope| envelope.session_id == Some(session))
        .filter_map(|envelope| match envelope.payload {
            DomainEvent::AssistantMessageCompleted(message) => Some(message.cut_off),
            _ => None,
        })
        .collect()
}

/// The source of each fragment each of `turn`'s compilations selected, by
/// compilation.
fn compiled_sources(harness: &Harness, turn: oath_core::ids::TurnId) -> Vec<Vec<String>> {
    oath_store::repository::inference::list_manifests_for_turn(&harness.db.reader().unwrap(), turn)
        .unwrap()
        .into_iter()
        .map(|manifest| {
            manifest
                .selected_fragments
                .into_iter()
                .map(|fragment| fragment.source_ref)
                .collect()
        })
        .collect()
}

/// The names of the tools `session`'s model asked for that were journaled.
fn requested_tools(harness: &Harness, session: SessionId) -> Vec<String> {
    harness
        .all_events()
        .into_iter()
        .filter(|envelope| envelope.session_id == Some(session))
        .filter_map(|envelope| match envelope.payload {
            DomainEvent::ToolCallRequested(requested) => Some(requested.tool_name),
            _ => None,
        })
        .collect()
}

// An answer cut off at the output limit is continued once, the host's note in
// the next call's context and nowhere before; its text is kept as its message,
// marked, and is never the turn's answer; the continuation's is, unmarked.
#[test]
fn a_cut_off_text_is_continued_once_and_completed_its_first_message_marked() {
    let h = Harness::with(&script(&[
        cut_off(serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": "the first half" }])),
        text("the whole answer"),
    ]));
    let session = open(&h, "answer at length");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("the whole answer")
    );
    assert_eq!(outcome.answer_failure, None);
    assert_eq!(outcome.model_calls, 2);
    assert_eq!(messages_cut_off(&h, session), [true, false]);
    let compiled = compiled_sources(&h, outcome.turn_id);
    assert_eq!(compiled.len(), 2);
    assert!(!compiled[0].iter().any(|s| s == "host.answer_cut_off"));
    assert_eq!(
        compiled[1]
            .iter()
            .filter(|s| *s == "host.answer_cut_off")
            .count(),
        1,
        "{:?}",
        compiled[1]
    );
}

// A cut-off answer's calls are never dispatched or made an operation, however
// whole their arguments look; the continuation's are.
#[test]
fn a_cut_off_call_is_never_made_an_operation() {
    let h = Harness::with(&script(&[
        cut_off(serde_json::json!([{
            "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
            "arguments": serde_json::json!({ "path": "src/lib.rs", "edits": [] }).to_string()
        }])),
        tool(
            "2",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        text("read it"),
    ]));
    let session = open(&h, "fix it");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(requested_tools(&h, session), ["inspect.file"]);
    assert_eq!(
        messages_cut_off(&h, session),
        [false],
        "the cut-off answer said nothing; the last did"
    );
    let compiled = compiled_sources(&h, outcome.turn_id);
    assert_eq!(compiled.len(), 3);
    assert!(compiled[1].iter().any(|s| s == "host.answer_cut_off"));
    assert!(
        !compiled[2].iter().any(|s| s == "host.answer_cut_off"),
        "the note was the continuation's alone"
    );
}

// A finish the provider gave that says nothing of the answer's end, or none at
// all, is taken as cut off: its calls never run.
#[test]
fn an_answer_with_no_known_finish_is_taken_as_cut_off() {
    let h = Harness::with(&script(&[
        finished(
            "UNKNOWN",
            serde_json::json!([{
                "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string()
            }]),
        ),
        text("done"),
    ]));
    let session = open(&h, "read");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert!(requested_tools(&h, session).is_empty());
}

// (**Provisional**, one continuation): a second answer cut off in a row ends
// the turn `FAILED`, saying the model's answers were cut off at the output
// limit, counted apart for evaluation; none of either's calls ran.
#[test]
fn two_cut_off_answers_in_a_row_fail_the_turn() {
    let h = Harness::with(&script(&[
        cut_off(serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": "half" }])),
        cut_off(serde_json::json!([
            { "kind": "ASSISTANT_TEXT", "text": "again" },
            { "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
              "arguments": "{\"path\": \"src/l" }
        ])),
        text("never asked"),
    ]));
    let session = open(&h, "answer at length");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert_eq!(outcome.status, TurnStatus::Failed);
    assert_eq!(
        outcome.answer_failure,
        Some(oath_core::session::AnswerFailure::CutOff)
    );
    let failure = outcome.failure.unwrap();
    assert!(failure.contains("cut off at the output limit"), "{failure}");
    assert_eq!(outcome.assistant_message, None, "neither is the answer");
    assert_eq!(messages_cut_off(&h, session), [true, true]);
    assert!(requested_tools(&h, session).is_empty());
    assert_eq!(outcome.model_calls, 2);
}

// An answer that is not cut off clears the count, so two cut off with a
// finished answer between are each continued.
#[test]
fn a_finished_answer_between_two_cut_off_ones_clears_the_count() {
    let h = Harness::with(&script(&[
        cut_off(serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": "half" }])),
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        cut_off(serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": "half again" }])),
        text("whole"),
    ]));
    let session = open(&h, "answer at length");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(outcome.assistant_message.as_deref(), Some("whole"));
}

// (**Provisional**, one nudge): an empty answer, whitespace alone included, is
// nudged once with the host's note, and the next answer is taken.
#[test]
fn an_empty_answer_is_nudged_once() {
    let h = Harness::with(&script(&[
        finished(
            "STOP",
            serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": " \n\t " }]),
        ),
        text("here it is"),
    ]));
    let session = open(&h, "say something");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(outcome.assistant_message.as_deref(), Some("here it is"));
    let compiled = compiled_sources(&h, outcome.turn_id);
    assert!(!compiled[0].iter().any(|s| s == "host.answer_empty"));
    assert!(compiled[1].iter().any(|s| s == "host.answer_empty"));
    assert_eq!(
        messages_cut_off(&h, session),
        [false],
        "the empty one recorded nothing"
    );
}

// A second empty answer in a row ends the turn `FAILED`, saying the model gave
// no answer, and never `TURN_COMPLETE`.
#[test]
fn two_empty_answers_in_a_row_fail_the_turn() {
    let h = Harness::with(&script(&[
        finished("STOP", serde_json::json!([])),
        finished(
            "STOP",
            serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": "   " }]),
        ),
        text("never asked"),
    ]));
    let session = open(&h, "say something");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert_eq!(
        outcome.answer_failure,
        Some(oath_core::session::AnswerFailure::Empty)
    );
    assert!(
        outcome
            .failure
            .unwrap()
            .contains("the model gave no answer"),
    );
    assert!(messages_cut_off(&h, session).is_empty());
}

// A call whose arguments are not one complete JSON object is never dispatched,
// whatever its answer's finish: it is recorded as malformed, refused as a call
// of no tool is, and the model told.
#[test]
fn a_malformed_call_is_never_dispatched_and_the_model_is_told() {
    let h = Harness::with(&script(&[
        finished(
            "TOOL_CALL",
            serde_json::json!([
                { "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                  "arguments": "{\"path\": \"src/li" },
                { "kind": "TOOL_CALL", "call_id": "2", "name": "inspect.file",
                  "arguments": "" },
                { "kind": "TOOL_CALL", "call_id": "3", "name": "inspect.file",
                  "arguments": "[\"src/lib.rs\"]" }
            ]),
        ),
        text("I will call it properly"),
    ]));
    let session = open(&h, "read");
    let outcome = run(&h, session, "go");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    let events: Vec<_> = h
        .all_events()
        .into_iter()
        .filter(|envelope| envelope.session_id == Some(session))
        .collect();
    let failed: Vec<String> = events
        .iter()
        .filter_map(|envelope| match &envelope.payload {
            DomainEvent::OperationFailed(failed) => Some(failed.error.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(failed.len(), 3);
    assert!(failed.iter().all(|e| e.contains("malformed")), "{failed:?}");
    assert!(
        !events.iter().any(|envelope| matches!(
            envelope.payload,
            DomainEvent::OperationStarted(_) | DomainEvent::OperationAuthorized(_)
        )),
        "never authorized, never started"
    );
}

// An answer that is not empty clears the count of empty ones, a cut-off answer
// among them, so an empty answer after it is nudged again.
#[test]
fn an_answer_between_two_empty_ones_clears_the_count() {
    for between in [
        tool(
            "1",
            "inspect.file",
            serde_json::json!({ "path": "src/lib.rs" }),
        ),
        cut_off(serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": "half" }])),
    ] {
        let h = Harness::with(&script(&[
            finished("STOP", serde_json::json!([])),
            between,
            finished("STOP", serde_json::json!([])),
            text("here it is"),
        ]));
        let session = open(&h, "say something");
        let outcome = run(&h, session, "go");
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
        assert_eq!(outcome.assistant_message.as_deref(), Some("here it is"));
    }
}

// --------------------------------------------------------------------------------
// What a failed call is charged
// --------------------------------------------------------------------------------

/// `harness`'s model calls as each began and ended: what it was admitted, and
/// what its completion says it was billed.
fn billed(
    harness: &Harness,
) -> Vec<(
    Option<oath_core::inference::AdmittedSpend>,
    Option<oath_core::inference::Billing>,
)> {
    let events = harness.all_events();
    events
        .iter()
        .filter_map(|e| match &e.payload {
            oath_core::event::DomainEvent::InferenceInvocationCompleted(c) => Some(c),
            _ => None,
        })
        .map(|completed| {
            let admitted = events.iter().find_map(|e| match &e.payload {
                oath_core::event::DomainEvent::InferenceInvocationStarted(s)
                    if s.invocation_id == completed.invocation_id =>
                {
                    s.admitted
                }
                _ => None,
            });
            (admitted, completed.billing)
        })
        .collect()
}

/// Limits a call is admitted within, its output held to what is left of 900
/// tokens, the first call taking all of it.
fn nine_hundred_output_tokens() -> TurnLimits {
    TurnLimits {
        resources: oath_core::budget::ResourceLimits {
            max_output_tokens: Some(900),
            ..oath_core::budget::ResourceLimits::default()
        },
        ..TurnLimits::default()
    }
}

// What crosses a turn's limit was paid for, so it is not lost: an answer that ends
// the turn is its answer, since nothing more is spent; and of one that asks for
// more, its words are recorded, its call is not run, and the turn ends on the limit.
#[test]
fn an_answer_that_crosses_the_turns_limit_is_not_lost() {
    let long = "It is the rounding in total(), ".repeat(20);
    let limits = || TurnLimits {
        resources: oath_core::budget::ResourceLimits {
            max_output_tokens: Some(20),
            ..oath_core::budget::ResourceLimits::default()
        },
        ..TurnLimits::default()
    };
    let harness = Harness::configured(&script(&[text(&long)]), tool_capabilities(), limits());
    let session = open(&harness, "what is wrong");
    let outcome = run(&harness, session, "what is wrong");
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    assert_eq!(outcome.assistant_message.as_deref(), Some(long.as_str()));

    let mut asking = read_lib(0);
    asking["items"].as_array_mut().unwrap().insert(
        0,
        serde_json::json!({ "kind": "ASSISTANT_TEXT", "text": long }),
    );
    let harness = Harness::configured(
        &script(&[asking, text("unreached")]),
        tool_capabilities(),
        limits(),
    );
    let session = open(&harness, "what is wrong");
    let outcome = run(&harness, session, "what is wrong");
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    assert_eq!(outcome.model_calls, 1);
    let events = harness.all_events();
    let named = |name: &str| {
        events
            .iter()
            .filter(|e| e.payload.type_name() == name)
            .count()
    };
    assert_eq!(named("session.assistant_message.completed"), 1);
    assert_eq!(named("operation.started"), 0, "its call was not run");
}

// A call whose answer was lost may have been billed for all it was admitted,
// and is charged that, so a turn's limit holds though the call reported
// nothing: here the lost call was admitted every output token the turn had
// left, so the turn ends on its output limit rather than retrying.
#[test]
fn a_lost_answer_is_charged_what_it_was_admitted_and_its_turn_ends_on_the_limit_it_reaches() {
    let harness = Harness::configured(
        &script(&[
            serde_json::json!({
                "kind": "FAIL", "class": "NETWORK",
                "message": "the response could not be read", "billed": "UNKNOWN"
            }),
            text("answered on a retry the turn could not afford"),
        ]),
        tool_capabilities(),
        nine_hundred_output_tokens(),
    );
    let session = open(&harness, "say something");
    let outcome = run(&harness, session, "say something");
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    assert_eq!(outcome.model_calls, 1, "no retry was made");
    let calls = billed(&harness);
    assert_eq!(calls.len(), 1);
    let (admitted, billing) = calls[0];
    let admitted = admitted.expect("recorded as it started");
    assert_eq!(admitted.output_tokens, 900, "all the turn had left");
    assert_eq!(admitted.cost_micros, None, "the scripted model is unpriced");
    assert_eq!(billing, Some(oath_core::inference::Billing::AtMost));
}

// A call whose provider answered with an error billed what it said, nothing,
// and one refused before it was sent billed nothing: neither is charged what
// it was admitted, and the turn retries and answers within the same limit.
#[test]
fn a_call_answered_with_an_error_or_never_sent_is_charged_nothing() {
    for (failure, billing) in [
        (
            serde_json::json!({ "kind": "FAIL", "class": "OVERLOADED", "message": "busy" }),
            oath_core::inference::Billing::Reported,
        ),
        (
            serde_json::json!({
                "kind": "FAIL", "class": "NETWORK",
                "message": "the connection was refused", "billed": "NOT_SENT"
            }),
            oath_core::inference::Billing::NotSent,
        ),
    ] {
        let harness = Harness::configured(
            &script(&[failure, text("answered")]),
            tool_capabilities(),
            nine_hundred_output_tokens(),
        );
        let session = open(&harness, "say something");
        let outcome = run(&harness, session, "say something");
        assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
        assert_eq!(outcome.model_calls, 2);
        let calls = billed(&harness);
        assert_eq!(
            calls
                .iter()
                .map(|(_, billing)| *billing)
                .collect::<Vec<_>>(),
            [Some(billing), Some(oath_core::inference::Billing::Reported)]
        );
        assert!(
            calls.iter().all(|(admitted, _)| admitted.is_some()),
            "each call's admission is recorded as it starts"
        );
    }
}
