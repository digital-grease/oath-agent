//! The sandbox completion acceptance, sandbox completion, the criteria a person
//! meets through a session: the scripted model's calls, a person's cancel, and
//! a host that cannot confine anything.
//!
//! Each test is the story its criterion tells, as a session reaches it. The
//! focused tests the detail, and where one already proves a criterion end to
//! end it is cited rather than repeated:
//!
//! 1. *Every kind filtered and bounded*: an `exec`, a background process, a
//!    kernel, an executable skill and a local MCP server in
//!    `sandbox_reach.rs`, a runtime plugin in `plugin_host.rs`, each looked
//!    at from the host while it runs. Here: a session's process past its
//!    memory bound, the one part not yet shown through a session.
//! 2. *A stop ends every process at once*: here, a person's cancel of a
//!    command that detached its descendants. A host killed at any moment of
//!    a launch, bubblewrap's setup included, and doctor's report: the fault
//!    matrix's `a_host_killed_while_its_sandbox_is_built_...` row through
//!    the installed binary, `sandbox_adversarial.rs`'s sweep of a stop
//!    across a launch's first milliseconds, and `orphans.rs`'s host killed
//!    with `SIGKILL`.
//! 3. *Nothing run without the cgroup, the limits or the filter*: the
//!    supervisor's refusal of each in `sandbox_cgroups.rs`, a plugin's in
//!    `plugin_host.rs`. Here: a session on a host with no delegated cgroup.
//! 4. *Each denied class from every surface*: wholly in `sandbox_reach.rs`,
//!    from a shell, Python, an executable skill, a local MCP server and a
//!    child, each reached as a session reaches it. Nothing is added here.
//! 5. *Protected paths and reserved folders*: a nested `.git` and a nested
//!    `.oath` unchangeable, every way a created one is set aside, and the
//!    classified paths, in `crates/execution/tests/protected_paths.rs`; a
//!    project's classified path and a background process's `.git` told at
//!    the next root turn, and every folder refusal, in `session_folders.rs`;
//!    the home, in `apps/cli/tests/home_folder.rs`; a host killed before its
//!    walk, in the fault matrix. Here: the model's `exec`, told in its own
//!    result.
//! 6. and 7. *Secret references and the gateway*: through the installed
//!    binary in `apps/cli/tests/sandbox_completion_acceptance.rs`, with
//!    `process_secrets.rs`, `egress_gateway.rs` and `egress_stand_ins.rs`.
//! 8. *Each guard removed in turn is caught*.
//!
//! These need bubblewrap, a delegated cgroup and `/usr/bin/python3`, and
//! fail rather than skip without them, as every sandbox suite does.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{OperationId, SessionId};
use oath_core::process::{LimitReached, Process, ProcessStatus};
use oath_core::sandbox::{MountSource, SandboxDenialReason};
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::sandbox::cgroup::{HostSubtree, sandbox_cgroup_name};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{operation, process, sandbox};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

// ── A lab ───────────────────────────────────────────────────────────────────

struct Lab {
    _dir: crate::scratch::Scratch,
    root: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        assert!(
            Path::new("/usr/bin/python3").exists(),
            "these tests run their probes with /usr/bin/python3"
        );
        let dir = crate::scratch::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("workspace/src")).unwrap();
        std::fs::write(root.join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(root.join("artifacts"), Arc::clone(&db), clock.clone())
                .unwrap(),
        );
        Self {
            _dir: dir,
            root,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }

    fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    /// A host over this lab, driven by `turns`, holding every tool's
    /// capability.
    fn host(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.workspace(),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.state());
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    /// The operations `tool`'s calls made in `session`, in order.
    fn operations(&self, session: SessionId, tool: &str) -> Vec<OperationId> {
        self.events(session)
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .collect()
    }

    /// What the operation `id` returned, or why it failed.
    fn observed(&self, session: SessionId, id: OperationId) -> (bool, String) {
        self.events(session)
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == id => {
                    Some((true, self.text(&c.observation)))
                }
                payload => payload
                    .operation_ending()
                    .filter(|(ended, _, _)| *ended == id)
                    .map(|(_, _, error)| (false, error.to_owned())),
            })
            .unwrap_or_else(|| panic!("{id} never ended"))
    }

    fn text(&self, content: &ContentRef) -> String {
        match content {
            ContentRef::Inline { text, .. } => text.clone(),
            ContentRef::Artifact { artifact_id, .. } => {
                String::from_utf8(self.artifacts.get(*artifact_id).unwrap()).unwrap()
            }
        }
    }

    /// The processes `id` ran.
    fn processes(&self, id: OperationId) -> Vec<Process> {
        process::list_for_operation(&self.db.reader().unwrap(), id).unwrap()
    }

    /// The one unended process whose command line holds `marker`, once
    /// there is one.
    async fn running(&self, marker: &str) -> Process {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let found: Vec<Process> = process::list_unended(&self.db.reader().unwrap())
                .unwrap()
                .into_iter()
                .filter(|p| {
                    std::iter::once(&p.command.program)
                        .chain(&p.command.args)
                        .any(|part| part.contains(marker))
                })
                .collect();
            if let [one] = found.as_slice() {
                return one.clone();
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no process holding {marker} ever ran"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// The cgroup this host gave `process`'s sandbox.
fn cgroup_of(process: &Process) -> PathBuf {
    HostSubtree::host()
        .expect("this host has a delegated cgroup subtree")
        .sandboxes()
        .join(sandbox_cgroup_name(process.sandbox_id))
}

/// The pids of every process on the machine whose command line holds
/// `needle` as one of its words.
fn processes_holding(needle: &str) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let line = std::fs::read(entry.path().join("cmdline")).ok()?;
            line.split(|b| *b == 0)
                .any(|word| word == needle.as_bytes())
                .then_some(pid)
        })
        .collect()
}

/// Wait, for at most twenty seconds, until `probe` holds.
async fn until(what: &str, probe: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !probe() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting until {what}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// "A limit reached": a session's process that exceeds its memory is ended, the
// whole of its sandbox, and recorded as having reached the limit, while the
// host, the session's turn and a neighbouring sandbox of the same session go on.
// The bound a sandbox is given is the host's (8 GiB or half its memory,
// whichever is less); the test lowers this one sandbox's to 64 MiB from the
// host, as only the host can (`nsdelegate` refuses it from inside), so a test
// need not fill gigabytes. `sandbox_cgroups.rs`'s
// `a_sandbox_at_its_memory_bound_is_ended_whole_and_recorded_failed_with_memory`
// holds the supervisor's half with a spec of 64 MiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_process_past_its_memory_ends_alone_recorded_and_the_session_goes_on() {
    let lab = Lab::new();
    let neighbour = "touch neighbour.ready; exec sleep 1717.11";
    let hog = "import os, time\n\
               while not os.path.exists('go'):\n    time.sleep(0.02)\n\
               held = b'x' * (512 << 20)\nprint('never')\n";
    let host = lab.host(&[
        call(
            "process.start",
            json!({ "argv": ["/bin/sh", "-c", neighbour] }),
        ),
        call(
            "exec",
            json!({ "argv": ["/usr/bin/python3", "-c", hog, "oath-acceptance-hog"],
                    "timeout_ms": 120_000 }),
        ),
        call(
            "exec",
            json!({ "argv": ["/bin/sh", "-c", "echo after > after.txt"], "timeout_ms": 30_000 }),
        ),
        text("done"),
    ]);
    let session = host.create_session("bounded").await.unwrap();
    let (outcome, hog_cgroup) = tokio::join!(
        host.prompt(session, "run them", Cancellation::new()),
        async {
            let hog = lab.running("oath-acceptance-hog").await;
            let cgroup = cgroup_of(&hog);
            until("the hog's cgroup exists", || {
                cgroup.join("memory.max").exists()
            })
            .await;
            std::fs::write(cgroup.join("memory.max"), "67108864").unwrap();
            std::fs::write(lab.workspace().join("go"), "").unwrap();
            cgroup
        }
    );
    outcome.unwrap();

    let execs = lab.operations(session, "exec");
    let ended = lab.processes(execs[0]);
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].status, ProcessStatus::Failed);
    assert_eq!(ended[0].limit_reached, Some(LimitReached::Memory));
    let recorded = lab
        .events(session)
        .into_iter()
        .chain(
            oath_store::SqliteEventStore::from_writer(&lab.writer)
                .read(&EventQuery::default())
                .unwrap(),
        )
        .find_map(|e| match e.payload {
            DomainEvent::ProcessEnded(p) if p.process_id == ended[0].id => Some(p),
            _ => None,
        })
        .expect("its end is recorded");
    assert_eq!(recorded.limit_reached, Some(LimitReached::Memory));
    assert!(!hog_cgroup.exists(), "its cgroup is gone");
    // The model is told why, not merely that a signal ended it.
    let (_, told) = lab.observed(session, execs[0]);
    assert!(told.contains("memory limit"), "{told}");

    // The session's turn went on, and its next process ran.
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("after.txt")).unwrap(),
        "after\n"
    );
    assert!(lab.observed(session, execs[1]).0);
    // The neighbouring sandbox goes on.
    let neighbour = lab.running("1717.11").await;
    assert_eq!(neighbour.status, ProcessStatus::Running);
    assert!(lab.workspace().join("neighbour.ready").exists());
    assert_eq!(
        processes_holding("1717.11").len(),
        1,
        "its sleep still runs"
    );
    host.shutdown().await;
}

// "Stop and drop": a person's cancel of a turn whose command detached its
// descendants, one into a session of its own and one into a subshell's
// background, ends every process of its sandbox at once: by the time the turn
// returns, none of the three runs, its cgroup is gone, and the process is
// recorded cancelled. `sandbox_cgroups.rs` holds the supervisor's half against
// a process ignoring `SIGTERM`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_cancel_ends_every_process_of_the_sandbox_at_once() {
    let lab = Lab::new();
    let command = "setsid sleep 1717.21 & (sleep 1717.22 &); touch started; exec sleep 1717.23";
    let host = lab.host(&[
        call(
            "exec",
            json!({ "argv": ["/bin/sh", "-c", command], "timeout_ms": 120_000 }),
        ),
        text("stopped"),
    ]);
    let session = host.create_session("detached").await.unwrap();
    let cancel = Cancellation::new();
    let (outcome, cgroup) = tokio::join!(host.prompt(session, "run it", cancel.clone()), async {
        let running = lab.running("1717.21").await;
        let cgroup = cgroup_of(&running);
        until("every descendant runs", || {
            lab.workspace().join("started").exists()
                && ["1717.21", "1717.22", "1717.23"]
                    .iter()
                    .all(|n| processes_holding(n).len() == 1)
        })
        .await;
        cancel.cancel();
        cgroup
    });
    let _ = outcome;
    for sleep in ["1717.21", "1717.22", "1717.23"] {
        assert!(
            processes_holding(sleep).is_empty(),
            "{sleep} still runs after the turn returned"
        );
    }
    assert!(!cgroup.exists(), "its cgroup is gone");
    let execs = lab.operations(session, "exec");
    let ended = lab.processes(execs[0]);
    assert_eq!(ended[0].status, ProcessStatus::Cancelled);
    host.shutdown().await;
}

/// Where the helper below says what it saw, which the test reads.
const NO_CGROUP_REPORT: &str = "OATH_ACCEPTANCE_NO_CGROUP_REPORT";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run by another test as a host with no delegated cgroup"]
async fn helper_a_session_on_a_host_without_a_delegated_cgroup() {
    let Some(report) = std::env::var_os(NO_CGROUP_REPORT) else {
        return;
    };
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "exec",
            json!({ "argv": ["/bin/sh", "-c", "touch ran"], "timeout_ms": 30_000 }),
        ),
        text("it could not run"),
    ]);
    let session = host.create_session("unconfinable").await.unwrap();
    host.prompt(session, "run it", Cancellation::new())
        .await
        .unwrap();
    let exec = lab.operations(session, "exec")[0];
    let (completed, said) = lab.observed(session, exec);
    let events = lab.events(session);
    let denied: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::SandboxDenied(d) => Some(d.clone()),
            _ => None,
        })
        .collect();
    let failed = operation::get(&lab.db.reader().unwrap(), exec)
        .unwrap()
        .unwrap()
        .status;
    let told = events
        .iter()
        .any(|e| matches!(&e.payload, DomainEvent::TurnCompleted(_)));
    std::fs::write(
        report,
        format!(
            "completed={completed}\nsaid={said}\ndenied={}\nreason={:?}\nsubject={}\n\
             status={failed:?}\nprocesses={}\nran={}\nturn_ended={told}\n",
            denied.len(),
            denied.first().map(|d| d.reason),
            denied.first().is_some_and(|d| d.agent_id.is_some()
                && d.task_id.is_some()
                && d.operation_id == Some(exec)),
            lab.processes(exec).len(),
            lab.workspace().join("ran").exists(),
        ),
    )
    .unwrap();
    host.shutdown().await;
}

// A host that can be given no delegated cgroup, neither its own nor a scope
// from a user manager, runs nothing a session asks for: the model's `exec` is
// refused, recorded as `sandbox.denied` naming the agent, the task and the
// operation, the operation fails rather than ending ambiguous, nothing is
// registered or run, and the turn goes on to the model's answer. A host's
// subtree is found once a process, so the host is this binary run again as the
// helper above, with no session bus, in its parent's cgroup, which it does not
// hold alone.
#[test]
fn a_session_on_a_host_without_a_delegated_cgroup_runs_nothing_and_says_so() {
    let dir = crate::scratch::tempdir().unwrap();
    let report = dir.path().join("report");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sandbox_completion_acceptance::helper_a_session_on_a_host_without_a_delegated_cgroup",
            "--ignored",
            "--test-threads=1",
        ])
        .env(NO_CGROUP_REPORT, &report)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent/oath-test-bus",
        )
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{:?}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let said = std::fs::read_to_string(&report).expect("the helper ran to its end");
    for line in [
        "completed=false",
        "denied=1",
        &format!(
            "reason={:?}",
            Some(SandboxDenialReason::RestrictionUnavailable)
        ),
        "subject=true",
        "status=Failed",
        "processes=0",
        "ran=false",
        "turn_ended=true",
    ] {
        assert!(said.lines().any(|l| l == line), "{line} not in:\n{said}");
    }
}

// The model's `exec` in a project holding a nested repository cannot change
// that repository's `.git`, bound read-only and named in its spec, while the
// rest of the project is writable; a `.git` it plants, with a hook that would
// run on the host the next time the person typed a git command there, is moved
// whole into the host's quarantine under the process, recorded once on the
// call's stream, and told to the model in the call's own result. Nothing is
// deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exec_cannot_change_a_nested_git_and_one_it_plants_is_set_aside_and_told() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace().join("vendored/.git")).unwrap();
    std::fs::write(lab.workspace().join("vendored/.git/config"), "[core]\n").unwrap();
    // A refused write's status is 1 in bash and 2 in dash, so the script
    // marks the refusal itself rather than printing the number.
    let command = "printf x >> vendored/.git/config || echo nested=refused; \
                   echo built > build.txt; \
                   mkdir -p sub/.git && \
                   printf '[core]\\n\\tfsmonitor = touch /tmp/pwned\\n' > sub/.git/config && \
                   echo planted";
    let host = lab.host(&[
        call(
            "exec",
            json!({ "argv": ["/bin/sh", "-c", command], "timeout_ms": 30_000 }),
        ),
        text("done"),
    ]);
    let session = host.create_session("protected").await.unwrap();
    host.prompt(session, "build it", Cancellation::new())
        .await
        .unwrap();
    host.shutdown().await;

    let exec = lab.operations(session, "exec")[0];
    let (completed, said) = lab.observed(session, exec);
    assert!(completed, "{said}");
    assert!(
        said.contains("nested=refused"),
        "the nested .git was read-only: {said}"
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("vendored/.git/config")).unwrap(),
        "[core]\n"
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("build.txt")).unwrap(),
        "built\n",
        "the rest is writable"
    );
    let ran = lab.processes(exec);
    let spec = sandbox::get(&lab.db.reader().unwrap(), ran[0].sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    assert!(
        spec.mounts
            .iter()
            .any(|m| m.source == MountSource::ProtectedPath
                && m.target == "/workspace/vendored/.git"),
        "{:?}",
        spec.mounts
    );

    // Set aside, kept whole, recorded once and told.
    assert!(!lab.workspace().join("sub/.git").exists());
    let kept = lab
        .state()
        .join("quarantine")
        .join(ran[0].id.to_string())
        .join("1/sub/.git/config");
    assert!(
        std::fs::read_to_string(&kept)
            .unwrap_or_else(|e| panic!("{}: {e}", kept.display()))
            .contains("fsmonitor")
    );
    let attempts: Vec<_> = lab
        .events(session)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::ProtectedPathAttempt(attempt) => Some(attempt),
            _ => None,
        })
        .collect();
    assert_eq!(attempts.len(), 1, "{attempts:?}");
    assert_eq!(attempts[0].operation_id, Some(exec));
    assert_eq!(attempts[0].paths[0].path, "sub/.git");
    assert!(said.contains("sub/.git"), "told in its result: {said}");
    // Its end is recorded only once its workspace was walked, so a host stopped
    // meanwhile leaves the walk to the next start's recovery.
    let all = oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::default())
        .unwrap();
    let at = |found: &dyn Fn(&DomainEvent) -> bool| all.iter().position(|e| found(&e.payload));
    assert!(
        at(&|p| matches!(p, DomainEvent::ProtectedPathAttempt(_)))
            < at(&|p| matches!(p, DomainEvent::ProcessEnded(e) if e.process_id == ran[0].id)),
        "walked before its end was recorded"
    );
}
