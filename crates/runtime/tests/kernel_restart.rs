//! A restart of a session's Python kernel that its person asks for, in a real
//! kernel in a real sandbox, driven by the scripted model.
//!
//! An execution running is interrupted and ends `UNKNOWN`; the namespace is
//! saved and restored into the next kernel, which starts at the next
//! execution; a clean restart sets the saved namespace aside, deleting
//! nothing, and needs no running kernel; a kernel that does not finish in
//! time is stopped without a save; what the kernel's code started with
//! `proc.start` goes on while its raw subprocesses end; and the restart is
//! the person's act on a session that has a kernel.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{PrincipalId, SeededIds, SessionId};
use oath_core::kernel::KernelEndReason;
use oath_core::operation::OperationStatus;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{kernel, operation, runtime_checkpoint, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

const SEED: u64 = 0x18_04;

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
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(
            dir.path().join("workspace/src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
        )
        .unwrap();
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
            .unwrap()
            .with_ids(Arc::new(SeededIds::new(SEED + 1))),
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

    fn config(&self, turns: &[serde_json::Value]) -> RuntimeConfig {
        RuntimeConfig::new(
            self.workspace(),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.dir.path().join("state"))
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

    /// A host that runs Python, driven by `turns`.
    fn python_host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.build(self.config(turns).with_python(python_data()))
    }

    /// A host that runs no Python, driven by `turns`.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.build(self.config(turns))
    }

    fn person(&self, session_id: SessionId) -> PrincipalId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .principal_id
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

    /// The observation of the last `python.execute` that completed.
    fn last_execution(&self, session_id: SessionId) -> String {
        self.events(session_id)
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                DomainEvent::OperationCompleted(completed) => {
                    let said = format!("{:?}", completed.observation);
                    said.contains("kernel kernel_").then_some(said)
                }
                _ => None,
            })
            .expect("an execution completed")
    }

    fn kernel_ends(&self, session_id: SessionId) -> Vec<oath_core::event::KernelEnded> {
        self.events(session_id)
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::KernelEnded(ended) => Some(ended),
                _ => None,
            })
            .collect()
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn python(code: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": serde_json::json!({ "code": code }).to_string() }]
    })
}

/// Code that marks the workspace once it runs, then runs until interrupted.
fn marks_then_runs(before: &str) -> String {
    format!(
        "import pathlib, time\n{before}\npathlib.Path('started').write_text('')\nwhile True:\n    \
         time.sleep(0.05)"
    )
}

/// Wait for the code to have marked the workspace: it is running.
async fn running(workspace: &Path) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !workspace.join("started").exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the execution never started"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// A shell loop that rewrites `name` in its working directory with the time
/// every 50 ms, by a whole file renamed into place.
///
/// Never `date > name`: the redirection empties the file before `date`
/// writes it, and a process killed between the two, as a raw subprocess is
/// when its kernel ends, leaves it empty for good, which [`changing`] would
/// read as never written.
fn rewrites(name: &str) -> String {
    format!("while true; do date +%s%N > {name}.next && mv {name}.next {name}; sleep 0.05; done")
}

/// Whether the file at `path`, which [`rewrites`]'s loop rewrites every
/// 50 ms while it runs, is still being rewritten: read, and read again
/// 400 ms later. An empty file is one the loop has not yet written, which
/// holds only because the loop never leaves it empty once it has.
async fn changing(path: PathBuf) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let before = std::fs::read_to_string(&path).unwrap_or_default();
        tokio::time::sleep(Duration::from_millis(400)).await;
        let after = std::fs::read_to_string(&path).unwrap_or_default();
        if !after.is_empty() {
            return before != after;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} never written",
            path.display()
        );
    }
}

async fn hosted<T>(
    host: &InProcessSessionRuntime,
    scenario: impl std::future::Future<Output = T>,
) -> T {
    let out = scenario.await;
    host.shutdown().await;
    out
}

/// A session whose kernel has saved `code`'s namespace, on a host that then
/// stopped, as a command-line host's command does.
async fn saved(lab: &Lab, code: &str) -> SessionId {
    let host = lab.python_host(&[python(code), text("set")]);
    hosted(&host, async {
        let session_id = host.create_session("restart").await.unwrap();
        host.prompt(session_id, "set", Cancellation::new())
            .await
            .unwrap();
        session_id
    })
    .await
}

fn refused<T: std::fmt::Debug>(result: Result<T, RuntimeError>, says: &str) {
    match result {
        Err(RuntimeError::Refused(why)) => assert!(why.contains(says), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
}

// A restart while an execution runs interrupts it, and it ends `UNKNOWN` saying
// the person restarted the kernel; the namespace, the interrupted code's
// assignment in it, is saved; the kernel ends `REQUESTED` naming who asked; and
// the next execution starts a new kernel restored from that save. A restart
// starts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_interrupts_the_running_execution_saves_and_the_next_kernel_restores_it() {
    let lab = Lab::new();
    let host = lab.python_host(&[
        python("kept = 7"),
        python(&marks_then_runs("kept = 8")),
        python("kept * 6"),
        text("done"),
    ]);
    let workspace = lab.workspace();
    let (session_id, restarted) = hosted(&host, async {
        let session_id = host.create_session("restart").await.unwrap();
        let person = lab.person(session_id);
        let turn = host.prompt(session_id, "go", Cancellation::new());
        let restart = async {
            running(&workspace).await;
            host.restart_kernel(person, session_id, false).await
        };
        let (outcome, restarted) = tokio::join!(turn, restart);
        outcome.unwrap();
        (session_id, restarted.unwrap())
    })
    .await;

    let first_kernel = restarted.kernel_id.expect("the kernel it ended");
    assert!(!restarted.stopped, "the code answered its interrupt");
    assert_eq!(restarted.discarded, None);
    let save = restarted.saved.expect("the namespace was saved");
    assert!(save.kept >= 1, "{save:?}");
    let saved = kernel::get_snapshot(&lab.db.reader().unwrap(), save.snapshot_id)
        .unwrap()
        .unwrap();
    assert!(saved.variables.contains(&"kept".to_owned()));

    let interrupted = restarted.interrupted.expect("the execution it interrupted");
    assert_eq!(
        operation::get(&lab.db.reader().unwrap(), interrupted)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Unknown
    );
    let reason = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::OperationUnknown(unknown) if unknown.operation_id == interrupted => {
                Some(unknown.reason)
            }
            _ => None,
        })
        .expect("operation.unknown");
    assert!(
        reason.contains("the person restarted the kernel"),
        "{reason}"
    );

    let ends = lab.kernel_ends(session_id);
    let requested = ends
        .iter()
        .find(|ended| ended.kernel_id == first_kernel)
        .expect("the first kernel's end");
    assert_eq!(requested.reason, KernelEndReason::Requested);
    assert_eq!(requested.requested_by, Some(lab.person(session_id)));
    assert_eq!(lab.count(session_id, "kernel.started"), 2);
    let said = lab.last_execution(session_id);
    assert!(
        said.contains("result: 48"),
        "restored from the save: {said}"
    );
    assert!(said.contains("restored from the last save"), "{said}");
}

// Across a person's restart: a thread the first cell left calls `oath.fs` again
// and again, and prints, while the second cell runs and while the restart waits
// for the second cell's calls and saves. Every call is refused, in the words a
// task's is, none is an operation and none holds the restart; what it prints is
// dropped and the interrupted cell's outcome counts it; and the refusals the
// thread kept are restored into the next kernel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_cells_thread_is_refused_across_a_restart_and_its_print_counted() {
    let lab = Lab::new();
    let host = lab.python_host(&[
        python(
            "import asyncio, threading, time\nimport oath\nseen = []\n\
             go = threading.Event()\n\
             def late():\n    go.wait(30)\n    while True:\n        try:\n            \
             asyncio.run(oath.fs.read('src/lib.rs'))\n            seen.append('read')\n        \
             except Exception as e:\n            seen.append(str(e))\n        \
             print('from the thread')\n        time.sleep(0.05)\n\
             threading.Thread(target=late, daemon=True).start()",
        ),
        python(&marks_then_runs("go.set()\ntime.sleep(0.5)")),
        python("sorted(set(seen))"),
        text("done"),
    ]);
    let workspace = lab.workspace();
    let (session_id, restarted) = hosted(&host, async {
        let session_id = host.create_session("threads").await.unwrap();
        let person = lab.person(session_id);
        let turn = host.prompt(session_id, "go", Cancellation::new());
        let restart = async {
            running(&workspace).await;
            host.restart_kernel(person, session_id, false).await
        };
        let (outcome, restarted) = tokio::join!(turn, restart);
        outcome.unwrap();
        (session_id, restarted.unwrap())
    })
    .await;
    assert!(!restarted.stopped, "the code answered its interrupt");
    assert!(restarted.saved.is_some(), "{restarted:?}");
    let interrupted = restarted.interrupted.expect("the second cell, interrupted");
    let reason = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::OperationUnknown(unknown) if unknown.operation_id == interrupted => {
                Some(unknown.reason)
            }
            _ => None,
        })
        .expect("operation.unknown");
    assert!(
        reason.contains("lines from an earlier execution's thread were dropped")
            || reason.contains("1 line from an earlier execution's thread was dropped"),
        "{reason}"
    );
    assert!(!reason.contains("from the thread"), "{reason}");
    let said = lab.last_execution(session_id);
    assert!(
        said.contains(
            "result: ['a host call is answered only while the execution that makes it runs']"
        ),
        "every call refused, and restored: {said}"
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
        "none of the thread's calls was an operation"
    );
}

// A clean restart records `kernel.namespace.discarded` naming the latest save,
// and the next kernel restores nothing; the saves stay as the session's
// artifacts; and a save made after the discard is restored again by the kernel
// after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_restart_restores_nothing_keeps_the_saves_and_a_later_save_restores_again() {
    let lab = Lab::new();
    let host = lab.python_host(&[
        python("kept = 7"),
        text("set"),
        python("fresh = 'kept' not in dir()"),
        text("looked"),
        python("[fresh, 'kept' in dir()]"),
        text("again"),
    ]);
    let session_id = hosted(&host, async {
        let session_id = host.create_session("clean").await.unwrap();
        let person = lab.person(session_id);
        host.prompt(session_id, "set", Cancellation::new())
            .await
            .unwrap();
        let before = kernel::latest_snapshot_for_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .expect("the first execution saved");

        let clean = host.restart_kernel(person, session_id, true).await.unwrap();
        assert!(clean.kernel_id.is_some(), "the idle kernel was ended");
        assert_eq!(clean.saved, None, "a clean restart saves nothing");
        assert_eq!(clean.interrupted, None);
        assert_eq!(clean.discarded, Some(before.id));
        assert_eq!(lab.count(session_id, "kernel.namespace.discarded"), 1);
        assert!(
            lab.artifacts.get(before.artifact_id).is_ok(),
            "the save set aside is kept"
        );

        host.prompt(session_id, "look", Cancellation::new())
            .await
            .unwrap();
        let said = lab.last_execution(session_id);
        assert!(!said.contains("restored"), "nothing restored: {said}");
        // A plain restart saves what the clean kernel made, after the
        // discard, and the next kernel restores it.
        let plain = host
            .restart_kernel(person, session_id, false)
            .await
            .unwrap();
        assert!(plain.saved.is_some());
        host.prompt(session_id, "again", Cancellation::new())
            .await
            .unwrap();
        session_id
    })
    .await;
    let said = lab.last_execution(session_id);
    assert!(said.contains("result: [True, False]"), "{said}");
    assert_eq!(lab.count(session_id, "kernel.restored"), 1, "only the last");
    let ends: Vec<_> = lab
        .kernel_ends(session_id)
        .into_iter()
        .map(|ended| ended.reason)
        .collect();
    assert_eq!(
        ends,
        vec![
            KernelEndReason::Requested,
            KernelEndReason::Requested,
            KernelEndReason::Shutdown
        ]
    );
}

// A clean restart needs no running kernel, so it works on a host whose kernels
// end with each command; the next kernel restores nothing; and a second with
// nothing saved since is refused as one already made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_restart_needs_no_kernel_and_a_second_with_nothing_saved_since_is_refused() {
    let lab = Lab::new();
    let session_id = saved(&lab, "kept = 7").await;
    let person = lab.person(session_id);
    let latest = kernel::latest_snapshot_for_session(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .expect("the host's stop saved the kernel");

    let host = lab.python_host(&[]);
    let clean = hosted(&host, host.restart_kernel(person, session_id, true))
        .await
        .unwrap();
    assert_eq!(clean.kernel_id, None, "no kernel was running");
    assert_eq!(clean.discarded, Some(latest.id));
    assert_eq!(
        kernel::starting_snapshot_for_session(&lab.db.reader().unwrap(), session_id).unwrap(),
        None
    );
    let again = lab.python_host(&[]);
    refused(
        hosted(&again, again.restart_kernel(person, session_id, true)).await,
        "set aside already",
    );
    // A host that runs no Python sets it aside all the same, and refuses
    // the second alike.
    refused(
        lab.host(&[]).restart_kernel(person, session_id, true).await,
        "set aside already",
    );
    assert_eq!(lab.count(session_id, "kernel.namespace.discarded"), 1);

    let next = lab.python_host(&[python("'kept' in dir()"), text("looked")]);
    hosted(&next, async {
        next.prompt(session_id, "look", Cancellation::new())
            .await
            .unwrap();
    })
    .await;
    let said = lab.last_execution(session_id);
    assert!(said.contains("result: False"), "{said}");
}

// A plain restart with no kernel running answers that none is, and records
// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_restart_with_no_kernel_running_answers_none_and_records_nothing() {
    let lab = Lab::new();
    let session_id = saved(&lab, "kept = 7").await;
    let person = lab.person(session_id);
    let before = lab.events(session_id).len();
    let host = lab.python_host(&[]);
    let plain = hosted(&host, host.restart_kernel(person, session_id, false))
        .await
        .unwrap();
    assert_eq!(plain.kernel_id, None);
    assert_eq!(plain.saved, None);
    assert_eq!(plain.discarded, None);
    assert_eq!(plain.interrupted, None);
    assert_eq!(lab.events(session_id).len(), before, "nothing recorded");
    // Nothing saved, nothing to set aside: a clean one on a fresh session
    // answers so, and records nothing either.
    let fresh = lab.host(&[]);
    let new_session = fresh.create_session("fresh").await.unwrap();
    let clean = fresh
        .restart_kernel(lab.person(new_session), new_session, true)
        .await
        .unwrap();
    assert_eq!(clean.discarded, None);
    assert_eq!(lab.count(new_session, "kernel.namespace.discarded"), 0);
}

// A kernel that does not finish the execution it was interrupted in is stopped
// without a save, ended `REQUESTED`, and the latest save stands: the next
// kernel restores what was saved before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kernel_that_does_not_finish_in_time_is_stopped_unsaved_and_the_latest_save_stands() {
    let lab = Lab::new();
    let ignores = "import pathlib, time\nkept = 'changed'\npathlib.Path('started').write_text('')\n\
                   while True:\n    try:\n        time.sleep(0.05)\n    except KeyboardInterrupt:\n        \
                   pass";
    let host = lab.python_host(&[
        python("kept = 7"),
        python(ignores),
        python("kept * 6"),
        text("done"),
    ]);
    let workspace = lab.workspace();
    let (session_id, restarted) = hosted(&host, async {
        let session_id = host.create_session("hung").await.unwrap();
        let person = lab.person(session_id);
        let turn = host.prompt(session_id, "go", Cancellation::new());
        let restart = async {
            running(&workspace).await;
            host.restart_kernel(person, session_id, false).await
        };
        let (outcome, restarted) = tokio::join!(turn, restart);
        outcome.unwrap();
        (session_id, restarted.unwrap())
    })
    .await;
    assert!(restarted.stopped, "{restarted:?}");
    assert_eq!(restarted.saved, None);
    let interrupted = restarted.interrupted.expect("the execution interrupted");
    assert_eq!(
        operation::get(&lab.db.reader().unwrap(), interrupted)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Unknown
    );
    assert_eq!(
        lab.kernel_ends(session_id)
            .first()
            .map(|ended| ended.reason),
        Some(KernelEndReason::Requested)
    );
    let said = lab.last_execution(session_id);
    assert!(said.contains("result: 42"), "the latest save stood: {said}");
}

// Invariant 7: every `ATTACHED` process the kernel's code started with
// `proc.start` goes on across a restart and is still its code's to read through
// the rebound handle, while a raw subprocess, an ephemeral descendant of the
// kernel, ends with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attached_processes_survive_a_restart_and_a_raw_subprocess_ends_with_the_kernel() {
    let lab = Lab::new();
    let start = format!(
        "import oath, subprocess\n\
         server = await oath.proc.start(['/bin/sh', '-c', '{attached}'])\n\
         raw = subprocess.Popen(['/bin/sh', '-c', '{raw}'])\n\
         'started'",
        attached = rewrites("attached"),
        raw = rewrites("raw"),
    );
    let host = lab.python_host(&[
        python(&start),
        text("started"),
        python("(await server.status())['status']"),
        text("asked"),
    ]);
    let workspace = lab.workspace();
    let changes = |name: &str| changing(workspace.join(name));
    let session_id = hosted(&host, async {
        let session_id = host.create_session("processes").await.unwrap();
        let person = lab.person(session_id);
        host.prompt(session_id, "start", Cancellation::new())
            .await
            .unwrap();
        assert!(changes("attached").await && changes("raw").await);

        let restarted = host
            .restart_kernel(person, session_id, false)
            .await
            .unwrap();
        assert!(restarted.kernel_id.is_some());
        assert!(changes("attached").await, "the attached process goes on");
        assert!(!changes("raw").await, "the raw subprocess ended");

        host.prompt(session_id, "ask", Cancellation::new())
            .await
            .unwrap();
        session_id
    })
    .await;
    let said = lab.last_execution(session_id);
    assert!(said.contains("result: 'RUNNING'"), "rebound: {said}");
}

// The restart is the session's person's act, on a session that has a kernel:
// another person's session is refused, an unknown one is not found, and an
// archived or deleted one is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_is_refused_but_for_the_persons_session_that_has_a_kernel() {
    let lab = Lab::new();
    let host = lab.host(&[text("hello"), text("again")]);
    let session_id = host.create_session("refusals").await.unwrap();
    host.prompt(session_id, "hello", Cancellation::new())
        .await
        .unwrap();
    let person = lab.person(session_id);

    refused(
        host.restart_kernel(PrincipalId::generate(), session_id, false)
            .await,
        "another principal's",
    );
    assert!(matches!(
        host.restart_kernel(person, SessionId::generate(), true)
            .await,
        Err(RuntimeError::SessionNotFound(_))
    ));

    host.archive(person, session_id, Cancellation::new())
        .await
        .unwrap();
    refused(
        host.restart_kernel(person, session_id, false).await,
        "archived",
    );
    host.unarchive(person, session_id).unwrap();
    host.delete(person, session_id, true, Cancellation::new())
        .await
        .unwrap();
    refused(
        host.restart_kernel(person, session_id, true).await,
        "deleted",
    );
}

// After a clean restart a runtime checkpoint names no save the discard set
// aside, so a fork of the session starts its kernel empty; and a fork's own
// clean restart sets aside the save it inherited, which its next kernel then
// does not restore.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_after_a_discard_names_no_save_and_a_fork_inherits_the_discard() {
    let lab = Lab::new();
    let parent = saved(&lab, "kept = 7").await;
    let person = lab.person(parent);
    let save = kernel::latest_snapshot_for_session(&lab.db.reader().unwrap(), parent)
        .unwrap()
        .unwrap();

    // A fork before the discard inherits the save, and its own clean
    // restart sets that inherited save aside.
    let early = lab.host(&[]).fork(person, parent).unwrap();
    let at_cut = runtime_checkpoint::list_for_session(&lab.db.reader().unwrap(), parent)
        .unwrap()
        .into_iter()
        .find(|c| c.id == early.checkpoint_id)
        .unwrap();
    assert_eq!(at_cut.kernel_snapshot_artifact, Some(save.artifact_id));
    let discarded = lab
        .host(&[])
        .restart_kernel(person, early.session_id, true)
        .await
        .unwrap();
    assert_eq!(discarded.discarded, Some(save.id), "the inherited save");
    let fork_host = lab.python_host(&[python("'kept' in dir()"), text("looked")]);
    hosted(&fork_host, async {
        fork_host
            .prompt(early.session_id, "look", Cancellation::new())
            .await
            .unwrap();
    })
    .await;
    assert!(
        lab.last_execution(early.session_id)
            .contains("result: False")
    );

    // The parent's own clean restart: the checkpoint a fork then writes at
    // the parent's present names no save, and the fork starts empty.
    lab.host(&[])
        .restart_kernel(person, parent, true)
        .await
        .unwrap();
    let late = lab.host(&[]).fork(person, parent).unwrap();
    let at_cut = runtime_checkpoint::list_for_session(&lab.db.reader().unwrap(), parent)
        .unwrap()
        .into_iter()
        .find(|c| c.id == late.checkpoint_id)
        .unwrap();
    assert_eq!(at_cut.kernel_snapshot_artifact, None, "{at_cut:?}");
    let fork_host = lab.python_host(&[python("'kept' in dir()"), text("looked")]);
    hosted(&fork_host, async {
        fork_host
            .prompt(late.session_id, "look", Cancellation::new())
            .await
            .unwrap();
    })
    .await;
    assert!(
        lab.last_execution(late.session_id)
            .contains("result: False")
    );
    assert_eq!(lab.count(late.session_id, "kernel.restored"), 0);
    assert!(
        lab.artifacts.get(save.artifact_id).is_ok(),
        "the parent's save is kept"
    );
}

/// Code whose namespace's first save blocks for longer than a restart's
/// interrupt grace, having marked the workspace as it starts: a value whose
/// handle, read only by the save, sleeps the first time it is.
const SLOW_FIRST_SAVE: &str = "import pathlib, sys, time\n\
class Slow:\n    \
    saves = 0\n    \
    @property\n    \
    def __oath_handle__(self):\n        \
        frame = sys._getframe(1)\n        \
        while frame is not None:\n            \
            if frame.f_code.co_name == 'save' and frame.f_code.co_filename.endswith('snapshot.py'):\n                \
                Slow.saves += 1\n                \
                if Slow.saves == 1:\n                    \
                    pathlib.Path('started').write_text('')\n                    \
                    time.sleep(7)\n                \
                break\n            \
            frame = frame.f_back\n        \
        return {'kind': 'artifact', 'id': 'artifact_00000000-0000-0000-0000-000000000000'}\n\
slow = Slow()\n\
kept = 1";

// A restart that arrives once an execution's code has finished, while its turn
// saves the namespace, interrupts nothing. It waits for the save, longer than
// the interrupt's grace, rather than stopping the kernel part way through it;
// the execution stays `COMPLETED`, its outcome standing, and the answer names
// no interrupted execution; and the kernel is ended once, `REQUESTED` naming
// who asked, its namespace saved again by the restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_during_the_save_after_an_execution_interrupts_nothing_and_waits_for_it() {
    let lab = Lab::new();
    let host = lab.python_host(&[python(SLOW_FIRST_SAVE), text("done")]);
    let workspace = lab.workspace();
    let (session_id, restarted) = hosted(&host, async {
        let session_id = host.create_session("saving").await.unwrap();
        let person = lab.person(session_id);
        let turn = host.prompt(session_id, "go", Cancellation::new());
        let restart = async {
            // The code has finished, and its turn's save is blocked.
            running(&workspace).await;
            host.restart_kernel(person, session_id, false).await
        };
        let (outcome, restarted) = tokio::join!(turn, restart);
        outcome.unwrap();
        (session_id, restarted.unwrap())
    })
    .await;

    assert_eq!(restarted.interrupted, None, "{restarted:?}");
    assert!(!restarted.stopped, "the save was waited for: {restarted:?}");
    assert!(restarted.saved.is_some(), "{restarted:?}");
    let events = lab.events(session_id);
    let execution = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "python.execute" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .expect("the execution");
    assert_eq!(
        operation::get(&lab.db.reader().unwrap(), execution)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Completed
    );
    assert!(
        !events.iter().any(|e| matches!(&e.payload,
            DomainEvent::OperationUnknown(u) if u.operation_id == execution)),
        "never unknown"
    );
    let said = lab.last_execution(session_id);
    assert!(
        said.contains("the person restarted the kernel once this had ended"),
        "{said}"
    );
    let ends = lab.kernel_ends(session_id);
    assert_eq!(ends.len(), 1, "ended once: {ends:?}");
    assert_eq!(ends[0].kernel_id, restarted.kernel_id.unwrap());
    assert_eq!(ends[0].reason, KernelEndReason::Requested);
    assert_eq!(ends[0].requested_by, Some(lab.person(session_id)));
}

// Item 9: a kernel that ends itself on the restart's own interrupt had not
// ended when the restart reached it, so it is the restart's act, ended
// `REQUESTED` naming who asked, never `CRASHED`; and the execution it
// interrupted ends `UNKNOWN`, named in the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kernel_that_ends_itself_on_the_restarts_interrupt_is_ended_requested_by_who_asked() {
    let lab = Lab::new();
    let exits = "import os, pathlib, time\npathlib.Path('started').write_text('')\ntry:\n    \
                 while True:\n        time.sleep(0.05)\nexcept KeyboardInterrupt:\n    \
                 os._exit(1)";
    let host = lab.python_host(&[python(exits), text("done")]);
    let workspace = lab.workspace();
    let (session_id, restarted) = hosted(&host, async {
        let session_id = host.create_session("exits").await.unwrap();
        let person = lab.person(session_id);
        let turn = host.prompt(session_id, "go", Cancellation::new());
        let restart = async {
            running(&workspace).await;
            host.restart_kernel(person, session_id, false).await
        };
        let (outcome, restarted) = tokio::join!(turn, restart);
        outcome.unwrap();
        (session_id, restarted.unwrap())
    })
    .await;

    assert_eq!(restarted.saved, None, "nothing left to save: {restarted:?}");
    let interrupted = restarted.interrupted.expect("the execution it interrupted");
    assert_eq!(
        operation::get(&lab.db.reader().unwrap(), interrupted)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Unknown
    );
    let ends = lab.kernel_ends(session_id);
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0].reason, KernelEndReason::Requested, "{ends:?}");
    assert_eq!(ends[0].requested_by, Some(lab.person(session_id)));
}
