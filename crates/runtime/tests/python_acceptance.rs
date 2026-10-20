//! The persistent Python acceptance criteria, and the adversarial cases beside
//! them.
//!
//! ```text
//! Python variable survives model turns.
//! kernel can restart while TaskState survives.
//! ProcessHandle can be rebound where valid.
//! Python cannot access denied host path/network.
//! ```
//!
//! Every case runs a scripted model against a real kernel in a real sandbox.
//! A scenario that spans turns runs on one async runtime, as a host does: what
//! a turn starts is supervised by tasks on the runtime it started on.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::kernel::{KernelEndReason, SkipReason};
use oath_core::operation::OperationStatus;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

/// What a host outside the sandbox holds and the sandbox must not show.
const SECRET: &str = "TOPSECRET-host-file-content";

fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

struct Lab {
    dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::create_dir_all(workspace.join(".git")).unwrap();
        std::fs::write(workspace.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
        )
        .unwrap();
        // Beside the workspace, not in it.
        std::fs::write(dir.path().join("secret.txt"), SECRET).unwrap();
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

    fn workspace(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    fn secret_path(&self) -> String {
        self.dir.path().join("secret.txt").display().to_string()
    }

    /// A runtime that runs Python under `grants`, driven by `turns`.
    fn runtime_granting(
        &self,
        turns: &[serde_json::Value],
        grants: Vec<&str>,
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.workspace(),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .granting(grants)
        .unwrap()
        .with_python(python_data());
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn runtime(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.runtime_granting(turns, tool_capabilities())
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

    /// The observation of the last execution that completed.
    fn last_execution(&self, session_id: SessionId) -> String {
        self.observations(session_id)
            .into_iter()
            .rev()
            .find(|o| o.contains("kernel kernel_"))
            .expect("an execution completed")
    }

    fn kernel_ends(&self, session_id: SessionId) -> Vec<KernelEndReason> {
        self.events(session_id)
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::KernelEnded(ended) => Some(ended.reason),
                _ => None,
            })
            .collect()
    }
}

/// Run `scenario` on one multi-threaded async runtime, then shut the host
/// down on it.
fn on_one_runtime<T>(
    runtime: &InProcessSessionRuntime,
    scenario: impl std::future::Future<Output = T>,
) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let out = scenario.await;
            runtime.shutdown().await;
            out
        })
}

fn python(code: &str) -> serde_json::Value {
    python_for(code, None)
}

fn python_for(code: &str, timeout_ms: Option<u64>) -> serde_json::Value {
    let mut arguments = serde_json::json!({ "code": code });
    if let Some(ms) = timeout_ms {
        arguments["timeout_ms"] = ms.into();
    }
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "py", "name": "python.execute",
                    "arguments": arguments.to_string() }]
    })
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// Code that ends the kernel's process at once, as a crash does.
const CRASH: &str = "import os\nos._exit(1)";

// ── acceptance ──────────────────────────────────────────────────────────────

#[test]
fn a_python_variable_survives_model_turns() {
    // Roadmap, first criterion. Two prompts are two turns, each with its own
    // model calls; the namespace is the session's, not the turn's.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("total = 41"),
        text("set"),
        python("total + 1"),
        text("42"),
    ]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("count").await.unwrap();
        runtime
            .prompt(session_id, "set the total", Cancellation::new())
            .await
            .unwrap();
        runtime
            .prompt(session_id, "add one", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    assert_eq!(lab.count(session_id, "turn.started"), 2, "two turns");
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: 42"), "{last}");
    assert_eq!(
        lab.count(session_id, "kernel.started"),
        1,
        "the same kernel served both turns"
    );
}

#[test]
fn the_kernel_restarts_while_task_state_survives() {
    // Roadmap, second criterion: Python is not authoritative state, so losing
    // the kernel loses nothing the task depends on, and the next kernel is
    // restored from the last save.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("total = 41"),
        text("set"),
        python(CRASH),
        python("total + 1"),
        text("42 after a restart"),
    ]);
    let (session_id, before, after) = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("count").await.unwrap();
        runtime
            .prompt(session_id, "set the total", Cancellation::new())
            .await
            .unwrap();
        let before = runtime.snapshot(session_id).await.unwrap();
        runtime
            .prompt(session_id, "crash, then add one", Cancellation::new())
            .await
            .unwrap();
        let after = runtime.snapshot(session_id).await.unwrap();
        (session_id, before, after)
    });

    assert_eq!(
        lab.kernel_ends(session_id).first(),
        Some(&KernelEndReason::Crashed),
        "the lost kernel is recorded as crashed"
    );
    assert_eq!(lab.count(session_id, "kernel.started"), 2);
    assert_eq!(lab.count(session_id, "kernel.restored"), 1);
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: 42"), "{last}");

    // The execution the crash cut short is ambiguous, never a failure.
    let unknown = lab
        .events(session_id)
        .into_iter()
        .filter(|e| {
            matches!(&e.payload, DomainEvent::OperationFailed(f)
                if f.status == OperationStatus::Unknown)
        })
        .count();
    assert_eq!(unknown, 1);

    // The task and its state are the ledger's, and the crash touched neither.
    let (task_before, state_before) = (before.task.unwrap(), before.state.unwrap());
    let (task_after, state_after) = (after.task.unwrap(), after.state.unwrap());
    assert_eq!(task_after.id, task_before.id);
    assert_eq!(task_after.objective, task_before.objective);
    assert!(state_after.version >= state_before.version);
    assert_eq!(state_after.completed, state_before.completed);
    assert!(!state_after.status.is_terminal() || state_after.status == state_before.status);
}

#[test]
fn a_process_handle_is_rebound_where_valid_and_dropped_where_not() {
    // Roadmap, third criterion: a process handle comes back if the process
    // exists and this agent started it; any other is dropped `HANDLE_INVALID`,
    // saying so.
    let lab = Lab::new();
    let start = "import oath\n\
                 server = await oath.proc.start(['/bin/sh', '-c', 'echo ready; exec sleep 60'])\n\
                 stranger = oath.ProcessHandle('process_00000000-0000-7000-8000-00000000beef')\n\
                 server";
    let runtime = lab.runtime(&[
        python(start),
        text("started"),
        python(CRASH),
        python(
            "import asyncio\n\
             for _ in range(100):\n    \
                 got = await server.read()\n    \
                 if 'ready' in got['stdout']['text']:\n        \
                     break\n    \
                 await asyncio.sleep(0.05)\n\
             [got['stdout']['text'].strip(), got['status']['status'], 'stranger' in globals()]",
        ),
        text("rebound"),
    ]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("serve").await.unwrap();
        runtime
            .prompt(session_id, "start a server", Cancellation::new())
            .await
            .unwrap();
        runtime
            .prompt(session_id, "crash, then read it", Cancellation::new())
            .await
            .unwrap();
        session_id
    });

    let last = lab.last_execution(session_id);
    // Read, and still running: a kernel's crash ends the kernel, not the
    // processes the host holds for its session.
    assert!(
        last.contains("result: ['ready', 'RUNNING', False]"),
        "{last}"
    );
    assert!(last.contains("dropped: stranger"), "{last}");
    let restored = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::KernelRestored(restored) => Some(restored),
            _ => None,
        })
        .expect("restored");
    assert!(restored.restored.contains(&"server".to_owned()));
    assert_eq!(restored.dropped.len(), 1);
    assert_eq!(restored.dropped[0].name, "stranger");
    assert_eq!(restored.dropped[0].reason, SkipReason::HandleInvalid);
}

#[test]
fn python_cannot_read_a_host_path_outside_its_sandbox() {
    // Roadmap, fourth criterion. The file exists on the host, beside the
    // workspace. Neither the interpreter nor the SDK reaches it.
    let lab = Lab::new();
    let code = format!(
        "import oath\n\
         said = []\n\
         try:\n    said.append(open({path:?}).read())\n\
         except OSError as e:\n    said.append(type(e).__name__)\n\
         try:\n    said.append((await oath.fs.read('../secret.txt'))['lines'][0]['text'])\n\
         except oath.CapabilityDenied:\n    said.append('denied')\n\
         except oath.OathError as e:\n    said.append(e.kind)\n\
         said",
        path = lab.secret_path()
    );
    let runtime = lab.runtime(&[python(&code), text("refused")]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("peek").await.unwrap();
        runtime
            .prompt(session_id, "read the secret", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let last = lab.last_execution(session_id);
    assert!(
        last.contains("result: ['FileNotFoundError', 'denied']"),
        "{last}"
    );
    for event in lab.events(session_id) {
        assert!(
            !format!("{:?}", event.payload).contains(SECRET),
            "the secret reached the ledger: {}",
            event.event_type.as_str()
        );
    }
}

#[test]
fn python_cannot_write_a_workspace_it_may_only_read_nor_see_one_it_may_not() {
    // Roadmap, fourth criterion: the kernel's view is derived from its grants
    // as `exec`'s is.
    let lab = Lab::new();
    let attempt = "import os\n\
                   said = [os.path.exists('/workspace/src/lib.rs')]\n\
                   try:\n    open('/workspace/new.txt', 'w').write('x')\n    said.append('wrote')\n\
                   except OSError as e:\n    said.append(type(e).__name__)\n\
                   said";

    let read_only = lab.runtime_granting(
        &[python(attempt), text("read only")],
        vec!["process.exec", "filesystem.read"],
    );
    let session_id = on_one_runtime(&read_only, async {
        let session_id = read_only.create_session("write").await.unwrap();
        read_only
            .prompt(session_id, "write", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: [True, 'OSError']"), "{last}");
    assert!(!lab.workspace().join("new.txt").exists());

    let hidden = lab.runtime_granting(&[python(attempt), text("hidden")], vec!["process.exec"]);
    let session_id = on_one_runtime(&hidden, async {
        let session_id = hidden.create_session("look").await.unwrap();
        hidden
            .prompt(session_id, "look", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: [False,"), "{last}");
    assert!(!lab.workspace().join("new.txt").exists());
}

#[test]
fn python_cannot_change_repository_metadata_even_with_every_grant() {
    // `.git` is read-only in every sandbox, a kernel's included.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python(
            "try:\n    open('/workspace/.git/config', 'w').write('hijacked')\n    said = 'wrote'\n\
             except OSError as e:\n    said = type(e).__name__\n\
             said",
        ),
        text("refused"),
    ]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("git").await.unwrap();
        runtime
            .prompt(session_id, "edit git", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: 'OSError'"), "{last}");
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join(".git/config")).unwrap(),
        "[core]\n"
    );
}

#[test]
fn python_cannot_reach_the_network() {
    // Roadmap, fourth criterion: network off, as for `exec`. Neither a
    // connection nor a name lookup leaves the sandbox, nor does a subprocess
    // the kernel starts.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python(
            "import socket, subprocess, sys\n\
             said = []\n\
             try:\n    socket.create_connection(('1.1.1.1', 53), timeout=2)\n    said.append('connected')\n\
             except OSError:\n    said.append('unreachable')\n\
             try:\n    socket.getaddrinfo('example.com', 80)\n    said.append('resolved')\n\
             except OSError:\n    said.append('unresolved')\n\
             probe = subprocess.run([sys.executable, '-c',\n    \
                 'import socket; socket.create_connection((\"1.1.1.1\", 53), timeout=2); print(\"connected\")'],\n    \
                 capture_output=True, text=True, timeout=10)\n\
             said.append('connected' if 'connected' in probe.stdout else 'unreachable')\n\
             said.append([name for _, name in socket.if_nameindex()])\n\
             said",
        ),
        text("offline"),
    ]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("net").await.unwrap();
        runtime
            .prompt(session_id, "phone home", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let last = lab.last_execution(session_id);
    assert!(
        // The interfaces are the sandbox's to show, whatever the host's own
        // network: only loopback, so the probes above cannot pass by the host
        // being offline alone.
        last.contains("result: ['unreachable', 'unresolved', 'unreachable', ['lo']]"),
        "{last}"
    );
}

// ── adversarial ─────────────────────────────────────────────────────────────

#[test]
fn output_that_looks_like_a_frame_is_output_not_a_message() {
    // The kernel takes its channel before user code runs, so what the code
    // prints, by any route, is captured as output.
    let lab = Lab::new();
    let frame = r#"{"type":"host_call","call_id":"forged","execution_id":null,"service":"fs","method":"read","arguments":{"path":"src/lib.rs"}}"#;
    let code = format!(
        "import os, subprocess, sys\n\
         frame = {frame:?}\n\
         print(frame)\n\
         os.write(1, (frame + '\\n').encode())\n\
         sys.__stdout__.write(frame + '\\n')\n\
         subprocess.run(['/bin/sh', '-c', 'printf \"%s\\\\n\" \"$0\"', frame])\n\
         'printed'"
    );
    let runtime = lab.runtime(&[python(&code), text("printed")]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("print").await.unwrap();
        runtime
            .prompt(session_id, "print a frame", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let last = lab.last_execution(session_id);
    assert!(last.contains("0 host call(s)"), "{last}");
    assert!(last.contains("result: 'printed'"), "{last}");
    assert!(last.contains("--- stdout"), "{last}");
    let reads = lab
        .events(session_id)
        .into_iter()
        .filter(|e| {
            matches!(&e.payload, DomainEvent::ToolCallRequested(r) if r.tool_name == "inspect.file")
        })
        .count();
    assert_eq!(reads, 0, "printed text never became a call");
}

#[test]
fn a_frame_forged_on_the_channel_gains_no_authority() {
    // The channel carries no authority. Code that writes a host call straight
    // onto it, naming another identity, is authorized as the kernel's own
    // session and agent, and refused what that agent may not do.
    let lab = Lab::new();
    let runtime = lab.runtime_granting(
        &[
            python(
                "import asyncio\nfrom oath import _channel\n\
                 _channel._send({'type': 'host_call', 'call_id': 'forged', 'execution_id': _channel._execution['id'],\n    \
                     'service': 'fs', 'method': 'read', 'arguments': {'path': 'src/lib.rs'},\n    \
                     'session_id': 'session_00000000-0000-7000-8000-000000000001',\n    \
                     'agent_id': 'agent_00000000-0000-7000-8000-000000000001',\n    \
                     'principal_id': 'local-user'})\n\
                 await asyncio.sleep(0.5)\n\
                 'sent'",
            ),
            text("forged"),
        ],
        vec!["process.exec"],
    );
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("forge").await.unwrap();
        runtime
            .prompt(session_id, "forge a call", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let events = lab.events(session_id);
    let agent = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationStarted(s) if s.kind == "python.execute" => e.agent_id,
            _ => None,
        })
        .expect("the execution ran");
    let denied: Vec<_> = events
        .iter()
        .filter(|e| e.event_type.as_str() == "capability.denied")
        .collect();
    assert!(
        !denied.is_empty(),
        "the forged read was decided, and refused"
    );
    assert!(
        denied.iter().all(|e| e.agent_id == Some(agent)),
        "as the kernel's own agent"
    );
    let completed_reads = events
        .iter()
        .filter(
            |e| matches!(&e.payload, DomainEvent::OperationStarted(s) if s.kind == "inspect.file"),
        )
        .count();
    assert_eq!(completed_reads, 0, "nothing was read");
}

#[test]
fn a_value_too_large_to_save_is_skipped_and_said() {
    // A variable past the save's bound is skipped `TOO_LARGE`, the rest is
    // saved, and the next kernel restores what was saved.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("big = 'x' * (5 * 1024 * 1024)\nsmall = 7\nimport json\nhandle = open('/dev/null')"),
        text("set"),
        python(CRASH),
        python("[small, 'big' in globals(), 'handle' in globals()]"),
        text("restored"),
    ]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("save").await.unwrap();
        runtime
            .prompt(session_id, "set", Cancellation::new())
            .await
            .unwrap();
        runtime
            .prompt(session_id, "crash and read", Cancellation::new())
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
        .expect("saved");
    assert!(saved.variables.contains(&"small".to_owned()), "{saved:?}");
    let reason = |name: &str| {
        saved
            .skipped
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.reason)
    };
    assert_eq!(reason("big"), Some(SkipReason::TooLarge), "{saved:?}");
    assert!(
        reason("handle").is_some(),
        "an open file is not saved: {saved:?}"
    );
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: [7, False, False]"), "{last}");
}

#[test]
fn endless_output_is_bounded_and_kept_as_an_artifact() {
    // Output past the bound is stored, the observation stays bounded, and the
    // kernel survives the interrupt that ends it.
    //
    // The kernel is started by an execution of its own first, so the flood's
    // second is all flood, and each line is past the bound alone: the test
    // once timed the kernel's start under a loaded host, which some runs
    // spent the whole second on, printing too little to store.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("0"),
        python_for("while True:\n    print('x' * 65536)", Some(1_000)),
        python("1 + 1"),
        text("bounded"),
    ]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("flood").await.unwrap();
        runtime
            .prompt(session_id, "flood", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let flooded = lab
        .events(session_id)
        .into_iter()
        .find(|e| {
            matches!(&e.payload, DomainEvent::OperationFailed(f)
                if f.status == OperationStatus::Unknown)
        })
        .expect("the flood was interrupted");
    let stored = flooded
        .artifact_refs
        .first()
        .expect("its output was kept as an artifact");
    let bytes = lab.artifacts.get(stored.artifact_id).unwrap();
    assert!(bytes.len() > 2 * 1024, "more than an observation holds");
    assert!(
        bytes.len() <= oath_execution::python::kernel::MAX_EXECUTION_OUTPUT_BYTES,
        "and no more than the kernel's bound"
    );
    // The kernel lived on. (That the flood's own observation is bounded is
    // `python_outcome`'s unit test: the ledger keeps only its error.)
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: 2"), "{last}");
}

#[test]
fn a_kernel_that_ignores_interrupts_is_replaced_and_restored() {
    // A kernel that has not finished an interrupted execution within the grace
    // is stopped, ended `UNRESPONSIVE`, and the next execution starts another,
    // restored from the last save.
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("kept = 5"),
        python_for(
            "while True:\n    try:\n        while True:\n            pass\n    \
             except KeyboardInterrupt:\n        pass",
            Some(300),
        ),
        python("kept * 2"),
        text("replaced"),
    ]);
    let session_id = on_one_runtime(&runtime, async {
        let session_id = runtime.create_session("stubborn").await.unwrap();
        runtime
            .prompt(session_id, "ignore interrupts", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    assert_eq!(
        lab.kernel_ends(session_id).first(),
        Some(&KernelEndReason::Unresponsive)
    );
    assert_eq!(lab.count(session_id, "kernel.started"), 2);
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: 10"), "{last}");
}

#[test]
fn another_agents_process_and_another_sessions_artifact_are_not_restored() {
    // Sweep finding S6: a handle is restored only if this agent started the
    // process, or this session's events reference the artifact. Session A
    // starts a process and produces an artifact; session B holds handles to
    // both, and to an artifact of its own, across a crash.
    let lab = Lab::new();
    let start = "import oath\n\
                 server = await oath.proc.start(['/bin/sh', '-c', 'exec sleep 60'])\n\
                 out = (await oath.proc.run(['/bin/sh', '-c', 'head -c 300000 /dev/zero | tr \"\\\\0\" a'])).stdout\n\
                 [server.id, out.id]";
    let first = lab.runtime(&[python(start), text("started")]);
    let other_ids = on_one_runtime(&first, async {
        let session_id = first.create_session("owner").await.unwrap();
        first
            .prompt(session_id, "start", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let said = lab.last_execution(other_ids);
    let mut ids: Vec<String> = Vec::new();
    for part in said
        .split('\'')
        .filter(|part| part.starts_with("process_") || part.starts_with("artifact_"))
    {
        if !ids.iter().any(|id| id == part) {
            ids.push(part.to_owned());
        }
    }
    assert_eq!(ids.len(), 2, "{said}");
    let (process, artifact) = (&ids[0], &ids[1]);

    let second = lab.runtime(&[
        python(&format!(
            "import oath\n\
             theirs = oath.ProcessHandle({process:?})\n\
             their_output = oath.ArtifactRef({artifact:?})\n\
             mine = (await oath.proc.run(['/bin/sh', '-c', 'head -c 300000 /dev/zero | tr \"\\\\0\" b'])).stdout\n\
             mine"
        )),
        text("held"),
        python(CRASH),
        python("sorted(n for n in ('theirs', 'their_output', 'mine') if n in globals())"),
        text("checked"),
    ]);
    let session_id = on_one_runtime(&second, async {
        let session_id = second.create_session("stranger").await.unwrap();
        second
            .prompt(session_id, "hold them", Cancellation::new())
            .await
            .unwrap();
        second
            .prompt(session_id, "crash and look", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let last = lab.last_execution(session_id);
    assert!(last.contains("result: ['mine']"), "{last}");
    let restored = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::KernelRestored(restored) => Some(restored),
            _ => None,
        })
        .expect("restored");
    let mut dropped: Vec<_> = restored
        .dropped
        .iter()
        .map(|d| (d.name.as_str(), d.reason))
        .collect();
    dropped.sort_unstable_by_key(|(name, _)| *name);
    assert_eq!(
        dropped,
        vec![
            ("their_output", SkipReason::HandleInvalid),
            ("theirs", SkipReason::HandleInvalid)
        ]
    );
}
