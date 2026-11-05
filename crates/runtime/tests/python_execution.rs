//! `python.execute` through the agent loop, in a real kernel in a real sandbox.
//!
//! The managed runtime is provisioned once into the shared test target
//! directory, where the execution layer's tests provision it too. Like those,
//! these fail rather than skip when it cannot be provisioned.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::kernel::{KernelEndReason, KernelStatus};
use oath_core::operation::OperationStatus;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{kernel, operation};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

/// Where the managed runtime lives for every test in the workspace.
fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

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

    fn config(&self, turns: &[serde_json::Value], grants: Vec<&str>) -> RuntimeConfig {
        RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants)
        .unwrap()
    }

    /// A runtime that runs Python, driven by `turns`.
    fn runtime(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.build(
            self.config(turns, tool_capabilities())
                .with_python(python_data()),
        )
    }

    fn build(&self, config: RuntimeConfig) -> InProcessSessionRuntime {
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

    /// Every completed operation's observation, in order.
    fn observations(&self, session_id: SessionId) -> Vec<String> {
        self.events(session_id)
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::OperationCompleted(completed) => {
                    Some(format!("{:?}", completed.observation))
                }
                _ => None,
            })
            .collect()
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn python(call_id: &str, code: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": call_id, "name": "python.execute",
                    "arguments": serde_json::json!({ "code": code }).to_string() }]
    })
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

#[test]
fn a_variable_one_execution_sets_is_there_for_the_next() {
    // One kernel per session, kept between executions, its namespace saved
    // after each.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("1", "x = 41"),
        python("2", "x + 1"),
        text("x + 1 is 42"),
    ]);
    let session_id = block_on(runtime.create_session("count")).unwrap();
    // The turn and the shutdown on one async runtime, as a host runs them.
    let outcome = block_on(async {
        let outcome = runtime
            .prompt(session_id, "add one", Cancellation::new())
            .await;
        runtime.shutdown().await;
        outcome
    })
    .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);

    let observations = lab.observations(session_id);
    assert_eq!(observations.len(), 2, "{observations:?}");
    assert!(
        observations[1].contains("result: 42"),
        "{}",
        observations[1]
    );
    assert!(
        observations[0].contains("x: int = 41"),
        "the catalog ends each result: {}",
        observations[0]
    );
    assert_eq!(
        lab.count(session_id, "kernel.started"),
        1,
        "one kernel, kept"
    );
    // After each execution, and at shutdown.
    assert_eq!(lab.count(session_id, "kernel.snapshot.created"), 3);

    let reader = lab.db.reader().unwrap();
    assert!(
        kernel::running_for_session(&reader, session_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(lab.count(session_id, "kernel.ended"), 1);
    let ended = kernel::latest_snapshot_for_session(&reader, session_id)
        .unwrap()
        .expect("saved");
    let record = kernel::get(&reader, ended.kernel_id).unwrap().unwrap();
    assert_eq!(record.end_reason, Some(KernelEndReason::Shutdown));
    let process = oath_store::repository::process::get(&reader, record.process_id)
        .unwrap()
        .unwrap();
    // Asked to end, it ended on its own.
    assert_eq!(process.status, oath_core::process::ProcessStatus::Exited);
    assert_eq!(process.exit_code, Some(0));
}

#[test]
fn a_restarted_host_restores_the_namespace_into_a_new_kernel() {
    // The latest save is restored when a later kernel starts, and a kernel does
    // not outlive its host.
    let lab = Lab::new();
    let first = lab.runtime(&[python("1", "x = 41"), text("set")]);
    let session_id = block_on(first.create_session("count")).unwrap();
    block_on(first.prompt(session_id, "set x", Cancellation::new())).unwrap();
    // Dropped without a shutdown, as a host that crashed is.
    drop(first);

    oath_runtime::workspaces::recover_processes(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &oath_store::DeferredCause::none(),
        &lab.dir.path().join("data"),
    )
    .unwrap();
    let ended: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::KernelEnded(ended) => Some(ended.reason),
            _ => None,
        })
        .collect();
    assert_eq!(ended, vec![KernelEndReason::HostLost]);
    // Its process ended with the async runtime that supervised it, and was
    // recorded so, not left running for recovery to guess at.
    let reader = lab.db.reader().unwrap();
    let lost = kernel::latest_snapshot_for_session(&reader, session_id)
        .unwrap()
        .unwrap();
    let lost = kernel::get(&reader, lost.kernel_id).unwrap().unwrap();
    let process = oath_store::repository::process::get(&reader, lost.process_id)
        .unwrap()
        .unwrap();
    assert_eq!(process.status, oath_core::process::ProcessStatus::Cancelled);
    drop(reader);

    let second = lab.runtime(&[python("2", "x + 1"), text("42")]);
    block_on(second.prompt(session_id, "add one", Cancellation::new())).unwrap();
    let observations = lab.observations(session_id);
    let last = observations.last().unwrap();
    assert!(last.contains("result: 42"), "{last}");
    assert!(last.contains("1 variable(s) restored"), "{last}");
    assert_eq!(lab.count(session_id, "kernel.restored"), 1);
    assert_eq!(lab.count(session_id, "kernel.started"), 2);

    let reader = lab.db.reader().unwrap();
    let running = kernel::running_for_session(&reader, session_id)
        .unwrap()
        .expect("the second host's kernel runs");
    assert_eq!(running.status, KernelStatus::Running);
    assert!(running.restored_from_snapshot_id.is_some());
    block_on(second.shutdown());
}

#[test]
fn an_sdk_call_is_an_operation_caused_by_the_execution() {
    // Each SDK call is its own operation, authorized by the capability the
    // direct tool uses, caused by the execution.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python(
            "1",
            "import oath\nr = await oath.fs.read('src/lib.rs')\nr['lines'][0]['text']",
        ),
        text("read"),
    ]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();

    let observations = lab.observations(session_id);
    let execution = observations
        .iter()
        .find(|o| o.contains("kernel "))
        .expect("the execution completed");
    assert!(execution.contains("answer() -> u8 { 42 }"), "{execution}");
    assert!(execution.contains("1 host call(s)"), "{execution}");

    let events = lab.events(session_id);
    let started = |kind: &str| {
        events
            .iter()
            .find(|e| matches!(&e.payload, DomainEvent::OperationStarted(s) if s.kind == kind))
            .unwrap_or_else(|| panic!("{kind} started"))
            .clone()
    };
    let execution_started = started("python.execute");
    let read_requested = events
        .iter()
        .find(|e| {
            matches!(&e.payload, DomainEvent::ToolCallRequested(r) if r.tool_name == "inspect.file")
        })
        .expect("the SDK call was requested");
    assert_eq!(read_requested.causation_id, Some(execution_started.id));
    // The execution was marked dispatched before its request reached the
    // kernel, so before the code could make the call; a read the code makes is
    // never marked.
    let DomainEvent::OperationStarted(execution) = &execution_started.payload else {
        unreachable!()
    };
    let dispatched = events
        .iter()
        .find(|e| {
            matches!(&e.payload, DomainEvent::OperationDispatched(d)
                if d.operation_id == execution.operation_id)
        })
        .expect("the execution was marked dispatched");
    assert_eq!(dispatched.causation_id, Some(execution_started.id));
    assert!(dispatched.global_seq < read_requested.global_seq);
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e.payload, DomainEvent::OperationDispatched(_)))
            .count(),
        1
    );
    let DomainEvent::ToolCallRequested(requested) = &read_requested.payload else {
        unreachable!()
    };
    let read = operation::get(&lab.db.reader().unwrap(), requested.operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(read.status, OperationStatus::Completed);
    // Both are in the ledger, the read completing inside the execution.
    assert_eq!(observations.len(), 2, "{observations:?}");
    assert!(
        observations[0].contains("src/lib.rs (1 lines"),
        "{observations:?}"
    );
    block_on(runtime.shutdown());
}

#[test]
fn an_sdk_call_authority_refuses_raises_capability_denied_in_python() {
    // Python has no privilege a direct tool lacks. Without `filesystem.read`,
    // the SDK's read is refused, typed.
    let lab = Lab::new();
    let runtime = lab.build(
        lab.config(
            &[
                python(
                    "1",
                    "import oath\ntry:\n    await oath.fs.read('src/lib.rs')\n    said = 'read'\n\
                     except oath.CapabilityDenied:\n    said = 'denied'\nsaid",
                ),
                text("refused"),
            ],
            vec!["process.exec"],
        )
        .with_python(python_data()),
    );
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();

    let observations = lab.observations(session_id);
    assert!(
        observations.iter().any(|o| o.contains("result: 'denied'")),
        "{observations:?}"
    );
    assert!(
        lab.count(session_id, "capability.denied") >= 1,
        "the refusal is recorded by the broker, as a direct tool's is"
    );
    block_on(runtime.shutdown());
}

#[test]
fn python_is_refused_without_process_exec() {
    // Running Python is `process.exec`. No grant, no kernel.
    let lab = Lab::new();
    let runtime = lab.build(
        lab.config(&[python("1", "1 + 1"), text("no")], vec!["filesystem.read"])
            .with_python(python_data()),
    );
    let session_id = block_on(runtime.create_session("run")).unwrap();
    block_on(runtime.prompt(session_id, "run", Cancellation::new())).unwrap();
    assert_eq!(lab.count(session_id, "kernel.started"), 0);
    assert!(lab.count(session_id, "capability.denied") >= 1);
}

#[test]
fn a_host_without_python_neither_offers_nor_runs_it() {
    // An unconfigured host says so rather than failing as if Python broke.
    let lab = Lab::new();
    let runtime = lab.build(lab.config(&[python("1", "1 + 1"), text("no")], tool_capabilities()));
    let session_id = block_on(runtime.create_session("run")).unwrap();
    let outcome = block_on(runtime.prompt(session_id, "run", Cancellation::new())).unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(lab.count(session_id, "kernel.started"), 0);
    assert_eq!(lab.count(session_id, "operation.started"), 0);
}

#[test]
fn an_execution_past_its_timeout_is_unknown_and_the_kernel_lives_on() {
    // Code stopped part way did an unknown part of its work. The interrupt
    // reaches the code, not the kernel. What it printed before then is kept,
    // and an outcome left unknown, which keeps no observation, says in its
    // reason where it stopped.
    let lab = Lab::new();
    let slow = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": serde_json::json!({
                        "code": "print('before the loop')\nkept = 7\nwhile True:\n    pass",
                        "timeout_ms": 300
                    }).to_string() }]
    });
    let runtime = lab.runtime(&[slow, python("2", "kept * 6"), text("done")]);
    let session_id = block_on(runtime.create_session("spin")).unwrap();
    block_on(runtime.prompt(session_id, "spin", Cancellation::new())).unwrap();

    // Recorded by an event of its own, never as a failure.
    assert_eq!(lab.count(session_id, "operation.failed"), 0);
    let unknown: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::OperationUnknown(unknown) => Some(unknown),
            _ => None,
        })
        .collect();
    assert_eq!(unknown.len(), 1, "{unknown:?}");
    assert!(unknown[0].reason.contains("timeout"), "{:?}", unknown[0]);
    // The end of its output, where IPython says the interrupt landed.
    let reason = &unknown[0].reason;
    let stopped = reason
        .split_once("--- stdout, the end of what it printed ---\n")
        .map(|(_, end)| end)
        .unwrap_or_else(|| panic!("where it stopped: {reason}"));
    assert!(
        stopped.contains("----> 3 while True:") && stopped.ends_with("KeyboardInterrupt:"),
        "{reason}"
    );
    assert_eq!(
        operation::get(&lab.db.reader().unwrap(), unknown[0].operation_id)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Unknown
    );
    let observations = lab.observations(session_id);
    assert!(
        observations.last().unwrap().contains("result: 42"),
        "the same kernel ran on: {observations:?}"
    );
    assert_eq!(lab.count(session_id, "kernel.started"), 1);
    block_on(runtime.shutdown());
}

// An execution whose kernel does not answer its interrupt within the grace
// keeps what it had received before the kernel was ended, said to be partial;
// its outcome is unknown, the kernel ends `UNRESPONSIVE`, and the next
// execution starts another.
#[test]
fn an_unresponsive_kernels_execution_keeps_what_it_had_printed_said_to_be_partial() {
    let lab = Lab::new();
    let stubborn = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": serde_json::json!({
                        "code": "import sys\nprint('printed before')\nsys.stderr.write('e' * 2000)\n\
                                 while True:\n    try:\n        \
                                 while True: pass\n    except KeyboardInterrupt:\n        pass",
                        "timeout_ms": 300
                    }).to_string() }]
    });
    let runtime = lab.runtime(&[stubborn, python("2", "1 + 1"), text("done")]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("stubborn").await.unwrap();
        runtime
            .prompt(session_id, "spin", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let unknown: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::OperationUnknown(unknown) => Some(unknown),
            _ => None,
        })
        .collect();
    assert_eq!(unknown.len(), 1, "{unknown:?}");
    // What does not fit is whole in an artifact its ending declares.
    let ending = lab
        .events(session_id)
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::OperationUnknown(_)))
        .unwrap();
    assert!(!ending.artifact_refs.is_empty(), "{ending:?}");
    let reason = &unknown[0].reason;
    assert!(reason.contains("the kernel was lost"), "{reason}");
    assert!(
        reason.contains("what it had printed and called before then, partial:"),
        "{reason}"
    );
    assert!(
        reason.contains("--- stdout, the end of what it printed ---\nprinted before"),
        "{reason}"
    );
    let ends: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::KernelEnded(ended) => Some(ended.reason),
            _ => None,
        })
        .collect();
    assert_eq!(
        ends.first(),
        Some(&KernelEndReason::Unresponsive),
        "{ends:?}"
    );
    assert!(last_execution(&lab, session_id).contains("result: 2"));
}

// A thread the first cell starts sleeps, then calls `oath.fs` and prints while
// the second cell runs. The call names the first cell, so it is refused, in the
// words a task's is, and no operation is recorded for it; what it prints is not
// the second cell's output; and the second cell's result says how many lines of
// an earlier execution's thread were dropped.
#[test]
fn an_earlier_cells_thread_is_refused_and_its_print_is_dropped_and_counted_in_the_next() {
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python(
            "1",
            "import asyncio, threading\nimport oath\nseen = []\n\
             go, finished = threading.Event(), threading.Event()\n\
             def late():\n    go.wait(30)\n    try:\n        \
             asyncio.run(oath.fs.read('src/lib.rs'))\n        seen.append('read')\n    \
             except Exception as e:\n        seen.append(str(e))\n    \
             print('from the thread')\n    print('and again')\n    finished.set()\n\
             threading.Thread(target=late, daemon=True).start()",
        ),
        python(
            "2",
            "import time\ngo.set()\nfinished.wait(30)\ntime.sleep(0.3)\n'cell two'",
        ),
        python("3", "seen"),
        text("done"),
    ]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("threads").await.unwrap();
        runtime
            .prompt(session_id, "run them", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let said: Vec<String> = lab
        .observations(session_id)
        .into_iter()
        .filter(|o| o.contains("kernel kernel_"))
        .collect();
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(said[1].contains("result: 'cell two'"), "{}", said[1]);
    assert!(said[1].contains("; 0 host call(s)"), "{}", said[1]);
    assert!(!said[1].contains("from the thread"), "{}", said[1]);
    assert!(
        said[1].contains("2 lines from an earlier execution's thread were dropped"),
        "{}",
        said[1]
    );
    assert!(
        said[2].contains(
            "result: ['a host call is answered only while the execution that makes it runs']"
        ),
        "{}",
        said[2]
    );
    let calls: Vec<String> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::OperationStarted(started) => Some(started.kind),
            _ => None,
        })
        .collect();
    assert_eq!(
        calls, ["python.execute"; 3],
        "the thread's call was never an operation"
    );
}

// A thread the first cell starts displays while the second cell runs. The
// display is not the second cell's: none of it is recorded, it takes none of
// the second cell's numbers, whose own display is still its first, and the
// second cell's result says a display frame naming another execution was
// refused.
#[test]
fn an_earlier_cells_thread_displays_nothing_as_the_next() {
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python(
            "1",
            "import threading\nfrom IPython.display import display\n\
             go, finished = threading.Event(), threading.Event()\n\
             def late():\n    go.wait(30)\n    \
             display({'text/plain': 'from the thread'}, raw=True)\n    finished.set()\n\
             threading.Thread(target=late, daemon=True).start()",
        ),
        python(
            "2",
            "from IPython.display import display\ngo.set()\nfinished.wait(30)\n\
             display({'text/plain': 'cell two'}, raw=True)\n'done'",
        ),
        text("done"),
    ]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("threads").await.unwrap();
        runtime
            .prompt(session_id, "run them", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let displays: Vec<(u32, Option<String>)> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::KernelDisplayProduced(display) => Some((display.index, display.text)),
            _ => None,
        })
        .collect();
    assert_eq!(displays, [(0, Some("cell two".to_owned()))]);
    let said: Vec<String> = lab
        .observations(session_id)
        .into_iter()
        .filter(|o| o.contains("kernel kernel_"))
        .collect();
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(!said[1].contains("from the thread"), "{}", said[1]);
    assert!(
        said[1].contains("1 display frame(s) naming another execution refused"),
        "{}",
        said[1]
    );
}

// A cell that catches an `oath` error from a refused write and returns normally
// completes, and its result names the call that failed, so the refusal is not
// read as success.
#[test]
fn a_cell_that_catches_a_refused_write_completes_and_names_the_failed_call() {
    let lab = Lab::new();
    rule(
        &lab,
        "filesystem.write",
        oath_core::capability::PolicyEffect::Deny,
    );
    let runtime = lab.runtime(&[
        python(
            "1",
            "import oath\ntry:\n    await oath.fs.patch('src/lib.rs', [{'op': 'REPLACE_RANGE', \
             'first_line': 1, 'last_line': 1, 'content': 'x'}])\n\
             except oath.CapabilityDenied:\n    pass\n'carried on'",
        ),
        text("done"),
    ]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("refused").await.unwrap();
        runtime
            .prompt(session_id, "write", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let said = last_execution(&lab, session_id);
    assert!(said.contains(": ok; 1 host call(s)"), "{said}");
    assert!(said.contains("result: 'carried on'"), "{said}");
    assert!(
        said.contains("1 host call(s) failed:\\n  fs.patch: "),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(lab.dir.path().join("workspace/src/lib.rs")).unwrap(),
        "pub fn answer() -> u8 { 42 }\n",
        "nothing was written"
    );
}

#[test]
fn an_sdk_call_that_needs_approval_asks_and_waits_inside_its_execution() {
    // Deferred holding an execution across an approval, which the design
    // decides: a call that needs an approval asks the person as the model's
    // call would, and the code waits for the answer inside its execution; the
    // turn never waits, and the answer lets the call run.
    use oath_core::capability::{
        GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
        ResourceMatch,
    };
    use oath_core::event::{NewEvent, PolicyRuleCreated, StreamRef};
    use oath_core::time::Clock;
    use oath_store::StateMutation;

    let lab = Lab::new();
    let rule = PolicyRule {
        id: lab.writer.ids().next(),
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
        created_at: lab.clock.now(),
        revoked_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule))],
        )
        .unwrap();

    let runtime = lab.runtime(&[
        python(
            "1",
            "import oath\ntry:\n    await oath.fs.read('src/lib.rs')\n    said = 'read'\n\
             except oath.ApprovalRequired:\n    said = 'ask first'\nsaid",
        ),
        text("needs approval"),
    ]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    // The person, beside the execution, allows it for the task.
    let answering = {
        let db = std::sync::Arc::clone(&lab.db);
        let writer = std::sync::Arc::clone(&lab.writer);
        let clock: std::sync::Arc<dyn Clock> = lab.clock.clone();
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
            let question = loop {
                if let Some(question) = oath_store::repository::approval::list_pending_for_session(
                    &db.reader().unwrap(),
                    session_id,
                )
                .unwrap()
                .pop()
                {
                    break question;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "no question was asked"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            oath_execution::ApprovalDesk::new(db, writer, clock)
                .resolve(
                    question.id,
                    oath_core::capability::ApprovalResolution::AllowedTask,
                    oath_core::principal::LOCAL_USER,
                )
                .unwrap();
        })
    };
    let outcome = block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    answering.join().unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "the turn never waits"
    );
    let observations = lab.observations(session_id);
    assert!(
        observations.iter().any(|o| o.contains("result: 'read'")),
        "{observations:?}"
    );
    assert_eq!(lab.count(session_id, "approval.requested"), 1);
    assert_eq!(lab.count(session_id, "turn.waiting"), 0);
    block_on(runtime.shutdown());
}

/// Commit a global policy rule with `effect` on `capability`.
fn rule(lab: &Lab, capability: &str, effect: oath_core::capability::PolicyEffect) {
    use oath_core::capability::{
        GrantConstraints, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
    };
    use oath_core::event::{NewEvent, PolicyRuleCreated, StreamRef};
    use oath_core::time::Clock;
    let rule = PolicyRule {
        id: lab.writer.ids().next(),
        scope: PolicyScope::Global,
        effect,
        matcher: PolicyMatcher::Capability {
            capability: capability.parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: lab.clock.now(),
        revoked_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![oath_store::StateMutation::InsertPolicyRule(Box::new(rule))],
        )
        .unwrap();
}

/// Run `scenario` and the host's shutdown on one async runtime.
fn hosted<T>(
    runtime: &InProcessSessionRuntime,
    scenario: impl std::future::Future<Output = T>,
) -> T {
    block_on(async {
        let out = scenario.await;
        runtime.shutdown().await;
        out
    })
}

fn last_execution(lab: &Lab, session_id: SessionId) -> String {
    lab.observations(session_id)
        .into_iter()
        .rev()
        .find(|o| o.contains("kernel kernel_"))
        .expect("an execution completed")
}

#[test]
fn what_could_not_be_saved_is_said_in_the_result() {
    // Sweep finding R1: a value that could not be saved is always reported, and
    // the catalog does not call it saved.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("1", "big = 'x' * (5 * 1024 * 1024)\nsmall = 1"),
        text("set"),
    ]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("save").await.unwrap();
        runtime
            .prompt(session_id, "set", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let said = last_execution(&lab, session_id);
    assert!(said.contains("not saved: big (too large)"), "{said}");
    assert!(
        said.contains("big: str = ") && said.contains("[not saved]"),
        "{said}"
    );
    assert!(said.contains("small: int = 1\\n"), "{said}");
}

#[test]
fn a_name_longer_than_any_listing_does_not_cost_the_save() {
    // Sweep finding R2: a name is the code's to choose; an unbounded one must
    // not push the save's record past the payload bound.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("1", "globals()['n' * 200_000] = 1\nkept = 2"),
        text("set"),
    ]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("names").await.unwrap();
        runtime
            .prompt(session_id, "set", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let saved = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::KernelSnapshotCreated(saved) => Some(saved),
            _ => None,
        })
        .expect("the save was recorded");
    assert!(saved.variables.contains(&"kept".to_owned()));
    assert!(saved.skipped.iter().all(|s| s.name.chars().count() <= 201));
}

#[test]
fn kernel_started_is_caused_by_the_execution_that_needed_it() {
    // Sweep finding D6.
    let lab = Lab::new();
    let runtime = lab.runtime(&[python("1", "1"), text("one")]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("cause").await.unwrap();
        runtime
            .prompt(session_id, "one", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let events = lab.events(session_id);
    let started = events
        .iter()
        .find(|e| matches!(&e.payload, DomainEvent::OperationStarted(s) if s.kind == "python.execute"))
        .unwrap();
    let kernel = events
        .iter()
        .find(|e| e.event_type.as_str() == "kernel.started")
        .unwrap();
    assert_eq!(kernel.causation_id, Some(started.id));
}

#[test]
fn a_kernel_whose_workspace_view_no_longer_holds_is_replaced() {
    // Sweep finding S1: authority is decided where it is used. A kernel started
    // with a writable workspace does not keep writing once the session may no
    // longer write: it is saved, ended `RESTARTED`, and replaced with one under
    // the view the session now has, its namespace restored.
    let lab = Lab::new();
    let write = "try:\n    open('/workspace/out.txt', 'w').write(label)\n    said = 'wrote'\n\
                 except OSError as e:\n    said = type(e).__name__\nsaid";
    let runtime = lab.runtime(&[
        python("1", &format!("label = 'first'\n{write}")),
        text("wrote"),
        python("2", &format!("label = 'second'\n{write}")),
        text("refused"),
    ]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("write").await.unwrap();
        runtime
            .prompt(session_id, "write", Cancellation::new())
            .await
            .unwrap();
        // The session may no longer write.
        rule(
            &lab,
            "filesystem.write",
            oath_core::capability::PolicyEffect::Deny,
        );
        runtime
            .prompt(session_id, "write again", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let observations = lab.observations(session_id);
    assert!(
        observations.iter().any(|o| o.contains("result: 'wrote'")),
        "{observations:?}"
    );
    let last = last_execution(&lab, session_id);
    assert!(last.contains("result: 'OSError'"), "{last}");
    assert!(last.contains("restored"), "{last}");
    assert_eq!(
        std::fs::read_to_string(lab.dir.path().join("workspace/out.txt")).unwrap(),
        "first"
    );
    let ends: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::KernelEnded(ended) => Some(ended.reason),
            _ => None,
        })
        .collect();
    assert_eq!(ends.first(), Some(&KernelEndReason::Restarted), "{ends:?}");
    assert_eq!(lab.count(session_id, "kernel.started"), 2);
}

#[test]
fn a_restored_process_handle_answers_from_its_record_on_a_later_host() {
    // Sweep finding D3: a handle is restored whatever its process's status, so
    // that it can still be asked after. On a host that does not hold the
    // process, it is answered from the record; a handle to nothing raises
    // `NotFound`, typed (finding D4).
    let lab = Lab::new();
    let first = lab.runtime(&[
        python(
            "1",
            "import oath\nserver = await oath.proc.start(['/bin/sh', '-c', 'echo up; exec sleep 60'])",
        ),
        text("started"),
    ]);
    let session_id = hosted(&first, async {
        let session_id = first.create_session("serve").await.unwrap();
        first
            .prompt(session_id, "start", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    drop(first);

    let second = lab.runtime(&[
        python(
            "2",
            "import oath\n\
             read = await server.read()\n\
             try:\n    await oath.ProcessHandle('process_00000000-0000-7000-8000-00000000beef').status()\n    \
                 missing = 'found'\n\
             except oath.NotFound:\n    missing = 'not_found'\n\
             [read['status']['status'], len(read['status']['artifacts']) > 0, missing]",
        ),
        text("answered"),
    ]);
    hosted(&second, async {
        second
            .prompt(session_id, "ask after it", Cancellation::new())
            .await
            .unwrap();
    });
    let said = last_execution(&lab, session_id);
    assert!(
        said.contains("result: ['CANCELLED', True, 'not_found']"),
        "{said}"
    );
}

#[test]
fn a_save_the_kernel_fails_ends_it_says_so_and_the_last_save_stands() {
    // Sweep findings C4, S3, and the documentation reading's second: the
    // kernel runs the user's code, which can replace the code that saves. A
    // save it fails ends it, recorded with the reason, the result says so,
    // and the next execution gets the last good save back.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("1", "kept = 5"),
        python(
            "2",
            "import oath_kernel.snapshot as s\ns.save = lambda *a: ('x' * 6_000_000, [], [], 0)",
        ),
        python("3", "kept"),
        text("done"),
    ]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("save").await.unwrap();
        runtime
            .prompt(session_id, "save", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let observations = lab.observations(session_id);
    assert!(
        observations
            .iter()
            .any(|o| o.contains("could not be saved") && o.contains("the kernel was ended")),
        "{observations:?}"
    );
    let last = last_execution(&lab, session_id);
    assert!(last.contains("result: 5"), "{last}");
    let ends: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::KernelEnded(ended) => Some(ended.reason),
            _ => None,
        })
        .collect();
    assert_eq!(ends.first(), Some(&KernelEndReason::Crashed), "{ends:?}");
    assert_eq!(lab.count(session_id, "kernel.started"), 2);
}

#[test]
fn a_last_save_that_cannot_be_read_is_said_and_the_kernel_serves_on() {
    // A restore failure is surfaced. A document the kernel cannot read leaves
    // an empty namespace, said with the result; the kernel's channel is whole,
    // so it serves.
    use oath_core::event::{KernelSnapshotCreated, NewEvent, StreamRef};
    use oath_core::time::Clock;
    let lab = Lab::new();
    let first = lab.runtime(&[python("1", "kept = 5"), text("set")]);
    let session_id = hosted(&first, async {
        let session_id = first.create_session("unreadable").await.unwrap();
        first
            .prompt(session_id, "set", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    drop(first);

    // The latest save, replaced by one whose document is not a document.
    let reader = lab.db.reader().unwrap();
    let mut latest = kernel::latest_snapshot_for_session(&reader, session_id)
        .unwrap()
        .unwrap();
    drop(reader);
    latest.id = lab.writer.ids().next();
    latest.artifact_id = lab
        .artifacts
        .put(
            b"{\"format\": \"oath.kernel.snapshot/1\", \"variables\": {\"kept\": {\"$bytes\": \"!!not base64\"}}}",
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Blob,
                "application/json",
            ),
        )
        .unwrap()
        .id;
    latest.created_at = lab.clock.now();
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                lab.clock.now(),
                DomainEvent::KernelSnapshotCreated(KernelSnapshotCreated::from(&latest)),
            )
            .session(session_id)
            .build(),
            vec![oath_store::StateMutation::InsertKernelSnapshot(Box::new(
                latest,
            ))],
        )
        .unwrap();

    let second = lab.runtime(&[python("2", "'kept' in globals()"), text("checked")]);
    hosted(&second, async {
        second
            .prompt(session_id, "check", Cancellation::new())
            .await
            .unwrap();
    });
    let said = last_execution(&lab, session_id);
    assert!(said.contains("the last save could not be read"), "{said}");
    assert!(said.contains("result: False"), "{said}");
}
