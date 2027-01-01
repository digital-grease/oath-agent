//! Every sandbox in a cgroup of its own, under the syscall filter.
//!
//! Each case launches real sandboxes through the bubblewrap backend and the
//! launch's trampoline, and looks at them from the host: which cgroup each
//! process is in, what the cgroup's limits are, what a limit reached is
//! recorded as, and what a stop leaves.
//!
//! **These tests need bubblewrap, a delegated cgroup and `/usr/bin/python3`,
//! and fail without them**, as the tests of `sandbox_adversarial` fail without
//! bubblewrap: a skip would let a host that cannot bound a sandbox report
//! that it does. On a desktop the delegated cgroup is a transient scope the
//! user's systemd manager makes for each test process, and removes once the
//! process and its sandboxes are gone.

use crate::common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use common::World;
use oath_core::event::{DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::{ProcessId, SandboxId};
use oath_core::process::{CommandLine, LimitReached, ProcessStatus};
use oath_core::sandbox::{SandboxBackendKind, SandboxSpec};
use oath_execution::sandbox::cgroup::{Delegation, HostSubtree, SLICE, scope_name};
use oath_execution::sandbox::syscall_filter::{program, sealed};
use oath_execution::sandbox::{
    HostBindings, PreparedSandbox, ProcessSignal, SYSCALL_FILTER, SandboxBackend, SandboxRefusal,
    SandboxedChild, Spawned, SystemLayout, WorkspaceAccess, derive_spec,
};
use oath_execution::supervisor::{Launch, Supervised};
use oath_execution::{BubblewrapBackend, CapabilityContext, ProcessSupervisor};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::process as process_repo;
use oath_store::{EventQuery, EventStore, SqliteEventStore};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The backend, checked to build sandboxes on this host, failing loudly
/// where it cannot.
fn bubblewrap() -> BubblewrapBackend {
    let backend = BubblewrapBackend::locate();
    if let Err(refusal) = runtime().block_on(backend.probe()) {
        panic!(
            "this host cannot build the sandbox these tests exercise ({:?}: {}). \
             They need bubblewrap and a delegated cgroup, such as the systemd user \
             manager gives; they fail rather than skip, so a host that cannot bound \
             code cannot report that it does.",
            refusal.reason, refusal.detail
        );
    }
    backend
}

/// The bubblewrap backend with smaller cgroup limits than every spec names,
/// so a test can reach one: the spec the supervisor records stays the derived
/// one, and the prepared sandbox, which the launch enforces, carries these.
#[derive(Debug)]
struct Shrunk {
    inner: BubblewrapBackend,
    memory_max_bytes: Option<u64>,
    tasks_max: Option<u64>,
}

#[async_trait]
impl SandboxBackend for Shrunk {
    fn kind(&self) -> SandboxBackendKind {
        self.inner.kind()
    }

    async fn probe(&self) -> Result<(), SandboxRefusal> {
        self.inner.probe().await
    }

    async fn prepare(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        let mut spec = spec.clone();
        if let Some(memory) = self.memory_max_bytes {
            spec.limits.memory_max_bytes = Some(memory);
        }
        if let Some(tasks) = self.tasks_max {
            spec.limits.tasks_max = Some(tasks);
        }
        self.inner.prepare(&spec, bindings).await
    }

    fn spawn(
        &self,
        prepared: &PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
    ) -> std::io::Result<Spawned> {
        self.inner.spawn(prepared, sandbox, cwd, command, stdin)
    }

    fn signal(&self, launcher_pid: u32, signal: ProcessSignal) -> std::io::Result<()> {
        self.inner.signal(launcher_pid, signal)
    }

    async fn stop(&self, child: &mut SandboxedChild) {
        self.inner.stop(child).await;
    }

    fn abandon(&self, child: &mut SandboxedChild) {
        self.inner.abandon(child);
    }
}

struct Lab {
    world: World,
    workspace: PathBuf,
    artifacts: Arc<dyn ArtifactStore>,
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .unwrap(),
        );
        Self {
            world,
            workspace,
            artifacts,
        }
    }

    fn context(&self) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: None,
        }
    }

    fn supervisor(&self, backend: Arc<dyn SandboxBackend>) -> ProcessSupervisor {
        ProcessSupervisor::new(
            backend,
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::clone(&self.artifacts),
        )
    }

    fn launch<'a>(&'a self, context: &'a CapabilityContext, script: &str) -> Launch<'a> {
        Launch {
            elevated: oath_execution::supervisor::Elevated::none(),
            context,
            access: WorkspaceAccess::ReadOnly,
            workspace_root: &self.workspace,
            cwd: "/workspace".to_owned(),
            command: CommandLine {
                program: "sh".to_owned(),
                args: vec!["-c".to_owned(), script.to_owned()],
            },
            timeout: Duration::from_secs(60),
            cancel: None,
            python_runtime: None,
            extensions: Vec::new(),
            dispatch: None,
            protection: Default::default(),
        }
    }

    /// Run `script` in a sandbox to its end.
    fn run(&self, backend: Arc<dyn SandboxBackend>, script: &str) -> Supervised {
        let context = self.context();
        let supervisor = self.supervisor(backend);
        runtime()
            .block_on(supervisor.run(self.launch(&context, script)))
            .expect("the process ran")
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::from_writer(&self.world.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
    }

    fn process(&self, process_id: ProcessId) -> oath_core::process::Process {
        process_repo::get(&self.world.db.reader().unwrap(), process_id)
            .unwrap()
            .unwrap()
    }
}

/// This host process's subtree.
fn subtree() -> &'static HostSubtree {
    HostSubtree::host().expect("this host has a delegated cgroup subtree")
}

/// Where the cgroup of the sandbox `sandbox` is, in this host's subtree.
fn cgroup_of(sandbox: SandboxId) -> PathBuf {
    let id = sandbox.to_string();
    subtree().sandboxes().join(format!(
        "sandbox-{}",
        id.strip_prefix("sandbox_").unwrap_or(&id)
    ))
}

/// The cgroup `pid` is in, relative to the unified hierarchy's root.
fn relative_cgroup(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
}

/// The cgroup `pid` is in, as a path in the cgroup filesystem: the subtree's
/// path less its own relative path is where the hierarchy is mounted.
fn cgroup_of_pid(pid: u32) -> Option<PathBuf> {
    let own = relative_cgroup(std::process::id())?;
    let subtree_relative = own.strip_suffix("/host")?;
    let subtree = subtree().path().to_str()?;
    let mount = subtree.strip_suffix(subtree_relative)?;
    Some(Path::new(mount).join(relative_cgroup(pid)?.trim_start_matches('/')))
}

/// The host processes whose command line is exactly `sleep <marker>`.
fn sleeping(marker: &str) -> Vec<u32> {
    let wanted = format!("sleep\0{marker}\0");
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let cmdline = std::fs::read(entry.path().join("cmdline")).ok()?;
            (String::from_utf8_lossy(&cmdline) == wanted).then_some(pid)
        })
        .collect()
}

/// The one host process whose command line is `sleep <marker>`, once the
/// sandbox's shell has become it.
///
/// A script that ends `echo ready; exec sleep <marker>` says `ready` before
/// its `exec`, so when the host reads `ready` the command may still be the
/// shell; under load it stays the shell for a while. The `exec` keeps the
/// pid, so what is waited for is the command line changing, for at most
/// twenty seconds.
fn the_command(marker: &str) -> u32 {
    let mut found = Vec::new();
    let became = within_twenty_seconds(|| {
        found = sleeping(marker);
        !found.is_empty()
    });
    assert!(became, "the command never became `sleep {marker}`");
    assert_eq!(found.len(), 1, "one command: {found:?}");
    found[0]
}

/// A marker no other test's sleep uses.
fn marker(salt: u32) -> String {
    format!("{}.{salt}", 3000 + std::process::id() % 1000)
}

/// Poll `probe` for at most twenty seconds.
fn within_twenty_seconds(mut probe: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if probe() {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A sandbox launched through the backend alone, its spec the narrowest one,
/// and what it wrote up to the line `ready`.
fn launched(
    runtime: &tokio::runtime::Runtime,
    backend: &BubblewrapBackend,
    script: &str,
) -> (Spawned, SandboxSpec, String) {
    use tokio::io::AsyncBufReadExt as _;
    let _entered = runtime.enter();
    let layout = SystemLayout::discover();
    let spec = derive_spec(WorkspaceAccess::Hidden, false, &layout);
    let bindings = HostBindings {
        shared: None,
        tools: None,
        reader: None,
        looked_at: None,
        workspace_root: PathBuf::from("/nonexistent"),
        layout,
        python_runtime: None,
        extensions: Default::default(),
        reserved: Default::default(),
        egress: None,
        masks: None,
        landlock: None,
        toolchain: None,
        files: None,
    };
    let prepared = runtime
        .block_on(backend.prepare(&spec, &bindings))
        .expect("this host builds sandboxes");
    let command = CommandLine {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
    };
    let mut spawned = backend
        .spawn(&prepared, SandboxId::generate(), "/", &command, false)
        .expect("launched");
    let stdout = spawned.child.stdout.take().unwrap();
    let out = runtime.block_on(async {
        let mut lines = tokio::io::BufReader::new(stdout).lines();
        let mut out = String::new();
        while let Ok(Some(line)) = lines.next_line().await {
            out.push_str(&line);
            out.push('\n');
            if line == "ready" {
                break;
            }
        }
        out
    });
    (spawned, spec, out)
}

/// End a sandbox launched by [`launched`], and wait for its cgroup to go.
fn end(runtime: &tokio::runtime::Runtime, mut spawned: Spawned) {
    let cgroup = spawned.cgroup().unwrap().path().to_owned();
    let _ = spawned.child.start_kill();
    spawned.cgroup().unwrap().kill().unwrap();
    let _ = runtime.block_on(spawned.child.wait());
    drop(spawned);
    assert!(
        within_twenty_seconds(|| !cgroup.exists()),
        "its cgroup outlived it"
    );
}

#[test]
fn the_host_moves_into_a_leaf_of_a_delegated_subtree_of_its_own() {
    // A transient scope from the user manager, delegated, in a slice of the
    // hosts' own, named for the host's pid and start time; the host in a leaf
    // of it, so the subtree may enable memory, pids and cpu for its sandboxes.
    bubblewrap();
    let subtree = subtree();
    let own = cgroup_of_pid(std::process::id()).unwrap();
    assert_eq!(own, subtree.path().join("host"), "the host is in its leaf");
    let procs = std::fs::read_to_string(subtree.path().join("cgroup.procs")).unwrap();
    assert_eq!(procs.trim(), "", "no process is in the subtree itself");
    let enabled = std::fs::read_to_string(subtree.path().join("cgroup.subtree_control")).unwrap();
    for controller in ["memory", "pids", "cpu"] {
        assert!(
            enabled.split_whitespace().any(|c| c == controller),
            "{enabled}"
        );
    }
    if let Delegation::TransientScope { unit } = subtree.delegation() {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        let start: u64 = stat[stat.rfind(')').unwrap() + 1..]
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(unit, &scope_name(std::process::id(), start));
        assert_eq!(
            subtree.path().file_name().unwrap().to_str(),
            Some(unit.as_str())
        );
        assert_eq!(
            subtree
                .path()
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_str(),
            Some(SLICE)
        );
    }
}

#[test]
fn every_process_of_a_sandbox_is_born_in_its_cgroup_with_the_specs_limits() {
    // The trampoline joins the cgroup before it becomes bubblewrap, so
    // bubblewrap, its namespace's init and the command are all inside, and the
    // limits are written before any is.
    let backend = bubblewrap();
    let mark = marker(11);
    let runtime = runtime();
    let (spawned, spec, _) = launched(
        &runtime,
        &backend,
        &format!("echo ready; exec sleep {mark}"),
    );
    let cgroup = spawned.cgroup().unwrap().path().to_owned();
    assert!(cgroup.starts_with(subtree().path()));
    // The cgroup is read once the shell has become the command, so every
    // process listed is one that stays.
    let command = the_command(&mark);
    let launcher = spawned.child.id().unwrap();
    let procs: Vec<u32> = std::fs::read_to_string(cgroup.join("cgroup.procs"))
        .unwrap()
        .split_whitespace()
        .map(|p| p.parse().unwrap())
        .collect();
    assert!(procs.contains(&launcher), "bubblewrap itself: {procs:?}");
    assert!(
        procs.len() >= 3,
        "bubblewrap, its init, the command: {procs:?}"
    );
    assert!(procs.contains(&command), "the command: {procs:?}");
    for pid in &procs {
        assert_eq!(cgroup_of_pid(*pid).as_deref(), Some(cgroup.as_path()));
    }
    let read = |file: &str| std::fs::read_to_string(cgroup.join(file)).unwrap();
    let limits = spec.limits;
    assert_eq!(
        read("memory.max").trim(),
        limits.memory_max_bytes.unwrap().to_string()
    );
    assert_eq!(read("memory.swap.max").trim(), "0");
    assert_eq!(read("memory.oom.group").trim(), "1");
    assert_eq!(read("pids.max").trim(), "512");
    assert_eq!(read("cpu.weight").trim(), "50");
    end(&runtime, spawned);
    assert!(sleeping(&mark).is_empty());
}

#[test]
fn a_process_inside_can_neither_raise_its_own_memory_max_nor_leave_its_cgroup() {
    // "Inside": no `/sys`, the cgroup namespace makes the sandbox's cgroup its
    // root, and the filter refuses every mount call.
    let backend = bubblewrap();
    let mark = marker(13);
    let script = format!(
        "cat /proc/self/cgroup; \
         ls /sys/fs/cgroup >/dev/null 2>&1 && echo SYS-VISIBLE; \
         mkdir -p /tmp/cg; mount -t cgroup2 none /tmp/cg 2>/dev/null && \
           {{ echo MOUNTED; echo $$ > /tmp/cg/cgroup.procs && echo LEFT-BY-MOUNT; }}; \
         unshare -C true 2>/dev/null && echo UNSHARED; \
         echo max > /sys/fs/cgroup/memory.max 2>/dev/null && echo RAISED; \
         echo 0 > /sys/fs/cgroup/cgroup.procs 2>/dev/null && echo LEFT; \
         echo ready; exec sleep {mark}"
    );
    let runtime = runtime();
    let (spawned, spec, out) = launched(&runtime, &backend, &script);
    let cgroup = spawned.cgroup().unwrap().path().to_owned();
    assert!(
        out.starts_with("0::/\n"),
        "the sandbox's cgroup is its root: {out}"
    );
    for escaped in [
        "SYS-VISIBLE",
        "MOUNTED",
        "UNSHARED",
        "RAISED",
        "LEFT",
        "LEFT-BY-MOUNT",
    ] {
        assert!(!out.lines().any(|l| l == escaped), "{escaped}: {out}");
    }
    assert_eq!(
        std::fs::read_to_string(cgroup.join("memory.max"))
            .unwrap()
            .trim(),
        spec.limits.memory_max_bytes.unwrap().to_string(),
        "its memory bound is as the host wrote it"
    );
    let command = the_command(&mark);
    assert_eq!(
        cgroup_of_pid(command).as_deref(),
        Some(cgroup.as_path()),
        "still in its cgroup"
    );
    end(&runtime, spawned);
}

#[test]
fn the_command_runs_under_the_syscall_filter_and_its_record_says_so() {
    // The filter reaches the command through the trampoline and bubblewrap's
    // `--seccomp`, a denied class is denied from a shell, and the process's
    // record and `process.started` name the filter applied, so a record never
    // overstates.
    let lab = Lab::new();
    let ran = lab.run(
        Arc::new(bubblewrap()),
        "grep -E '^Seccomp' /proc/self/status; \
         python3 -c 'import ctypes; libc = ctypes.CDLL(None, use_errno=True); \
         print(\"io_uring_setup\", libc.syscall(425, 1, 0), ctypes.get_errno())'",
    );
    let out = match &ran.stdout {
        oath_execution::ResultPayload::Inline { text } => text.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(ran.status, ProcessStatus::Exited, "{out}");
    assert!(out.contains("Seccomp:\t2"), "{out}");
    assert!(out.contains("Seccomp_filters:\t1"), "{out}");
    // Denied with EPERM (1); with no filter the kernel answers EFAULT (14)
    // to the null pointer.
    assert!(out.contains("io_uring_setup -1 1\n"), "{out}");
    let process = lab.process(ran.process_id);
    assert_eq!(process.applied_syscall_filter, Some(SYSCALL_FILTER));
    let started = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ProcessStarted(started) => Some(started),
            _ => None,
        })
        .unwrap();
    assert_eq!(started.applied_syscall_filter, Some(SYSCALL_FILTER));
}

#[test]
fn a_sandbox_at_its_memory_bound_is_ended_whole_and_recorded_failed_with_memory() {
    // A sandbox past its memory is ended, every process in it, recorded FAILED
    // with MEMORY, and the host and every other sandbox go on. Its private
    // tmpfs's pages are charged to it, so filling /tmp reaches the bound with
    // no swap to spill into.
    let lab = Lab::new();
    let neighbour_mark = marker(17);
    let mark = marker(19);
    let neighbour = {
        let context = lab.context();
        let supervisor = lab.supervisor(Arc::new(bubblewrap()));
        let runtime = runtime();
        let id = runtime
            .block_on(
                supervisor.start(lab.launch(&context, &format!("exec sleep {neighbour_mark}"))),
            )
            .unwrap()
            .process_id;
        (supervisor, runtime, id)
    };
    assert!(within_twenty_seconds(
        || !sleeping(&neighbour_mark).is_empty()
    ));

    let shrunk = Arc::new(Shrunk {
        inner: bubblewrap(),
        memory_max_bytes: Some(64 << 20),
        tasks_max: None,
    });
    let ran = lab.run(
        shrunk,
        &format!("sleep {mark} & head -c 400000000 /dev/zero > /tmp/fill; echo survived"),
    );
    assert_eq!(ran.status, ProcessStatus::Failed);
    assert_eq!(ran.exit_code, None);
    let process = lab.process(ran.process_id);
    assert_eq!(process.status, ProcessStatus::Failed);
    assert_eq!(process.limit_reached, Some(LimitReached::Memory));
    let ended = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ProcessEnded(ended) if ended.process_id == ran.process_id => Some(ended),
            _ => None,
        })
        .unwrap();
    assert_eq!(ended.limit_reached, Some(LimitReached::Memory));
    assert!(sleeping(&mark).is_empty(), "ended whole");
    assert!(
        within_twenty_seconds(|| !cgroup_of(ran.sandbox_id).exists()),
        "its cgroup is removed"
    );

    // The host goes on: its neighbour still runs, and a new sandbox runs.
    assert_eq!(sleeping(&neighbour_mark).len(), 1, "the neighbour went on");
    let after = lab.run(Arc::new(bubblewrap()), "echo after");
    assert_eq!(after.exit_code, Some(0));
    assert_eq!(lab.process(after.process_id).limit_reached, None);
    let (supervisor, runtime, _) = neighbour;
    runtime.block_on(supervisor.shutdown());
    assert!(sleeping(&neighbour_mark).is_empty());
}

#[test]
fn a_task_refused_at_the_bound_is_recorded_whatever_the_status() {
    // The kernel counts every task and says when one is refused; the process is
    // recorded with TASKS, here having exited 0.
    let lab = Lab::new();
    let shrunk = Arc::new(Shrunk {
        inner: bubblewrap(),
        memory_max_bytes: None,
        tasks_max: Some(16),
    });
    let ran = lab.run(
        shrunk,
        "python3 -c '
import os, time
for _ in range(64):
    try:
        if os.fork() == 0:
            time.sleep(2)
            os._exit(0)
    except OSError:
        print(\"refused\")
        break
'",
    );
    let out = match &ran.stdout {
        oath_execution::ResultPayload::Inline { text } => text.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(ran.status, ProcessStatus::Exited, "{out}");
    assert_eq!(ran.exit_code, Some(0));
    assert!(out.contains("refused"), "{out}");
    let process = lab.process(ran.process_id);
    assert_eq!(process.limit_reached, Some(LimitReached::Tasks));
    assert_eq!(process.status, ProcessStatus::Exited);
}

#[test]
fn a_background_processs_report_names_the_bound_its_sandbox_reached() {
    // Carried: a held process's report, what `process.status`, `process.read`,
    // `process.wait` and `process.stop` answer with, names the bound its
    // sandbox reached once it has ended, as `exec`'s result does, while its
    // supervisor holds it and from its record after.
    let lab = Lab::new();
    let context = lab.context();
    let shrunk: Arc<dyn SandboxBackend> = Arc::new(Shrunk {
        inner: bubblewrap(),
        memory_max_bytes: None,
        tasks_max: Some(16),
    });
    let supervisor = lab.supervisor(Arc::clone(&shrunk));
    let runtime = runtime();
    let script = "python3 -c '
import os, time
for _ in range(64):
    try:
        if os.fork() == 0:
            time.sleep(2)
            os._exit(0)
    except OSError:
        print(\"refused\")
        break
'";
    let process_id = runtime
        .block_on(supervisor.start(lab.launch(&context, script)))
        .unwrap()
        .process_id;
    let report = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let report = supervisor
                    .held()
                    .report(process_id, (&lab.context()).into())
                    .unwrap();
                if report.status.is_terminal() {
                    return report;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the process ended")
    });
    assert_eq!(report.status, ProcessStatus::Exited);
    assert_eq!(report.limit_reached, Some(LimitReached::Tasks));
    assert_eq!(
        lab.process(process_id).limit_reached,
        Some(LimitReached::Tasks)
    );
    // A host that no longer holds it reads it from its record.
    let later = lab.supervisor(shrunk);
    let recorded = later.held().report(process_id, (&context).into()).unwrap();
    assert_eq!(recorded.limit_reached, Some(LimitReached::Tasks));
    runtime.block_on(supervisor.shutdown());
}

#[test]
fn a_stop_ends_every_process_of_a_sandbox_at_once_and_removes_its_cgroup() {
    // A stop is `cgroup.kill`, which ends every process however it detached,
    // and a command that ignores `SIGTERM` with them; the supervisor reports
    // only once the cgroup is empty, and the emptied cgroup is removed.
    let lab = Lab::new();
    let mark = marker(23);
    let context = lab.context();
    let supervisor = lab.supervisor(Arc::new(bubblewrap()));
    let runtime = runtime();
    let script =
        format!("trap '' TERM; setsid sleep {mark} & (sleep {mark} &); sleep {mark} & wait");
    let process_id = runtime
        .block_on(supervisor.start(lab.launch(&context, &script)))
        .unwrap()
        .process_id;
    assert!(within_twenty_seconds(|| sleeping(&mark).len() == 3));
    let sandbox = lab.process(process_id).sandbox_id;
    let cgroup = cgroup_of(sandbox);
    assert!(cgroup.exists());
    let report = runtime
        .block_on(
            supervisor
                .held()
                .stop(process_id, (&context).into(), Duration::from_millis(200)),
        )
        .unwrap();
    assert_eq!(report.status, ProcessStatus::Cancelled);
    assert!(
        sleeping(&mark).is_empty(),
        "every process ended with the stop"
    );
    assert!(
        within_twenty_seconds(|| !cgroup.exists()),
        "its cgroup is removed"
    );
}

#[test]
fn the_filter_the_trampoline_opens_cannot_be_changed_or_inherited() {
    // Sealed against every write, shrink and grow, so the bytes bubblewrap
    // reads are those the host built; close-on-exec, so no process the host
    // starts inherits it, and a launch opens it by path.
    use std::io::{Read as _, Write as _};
    let program = program(SYSCALL_FILTER).unwrap();
    let filter = sealed(&program).unwrap();
    assert!(
        Arc::ptr_eq(&filter, &sealed(&program).unwrap()),
        "written once a program"
    );
    let mut bytes = Vec::new();
    std::fs::File::open(filter.path())
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, program.to_bytes());

    let mut writable = std::fs::OpenOptions::new()
        .write(true)
        .open(filter.path())
        .unwrap();
    assert!(writable.write_all(b"\0\0\0\0\0\0\0\0").is_err(), "written");
    assert!(writable.set_len(0).is_err(), "shrunk");
    assert!(writable.set_len(1 << 20).is_err(), "grown");
    let mut again = Vec::new();
    std::fs::File::open(filter.path())
        .unwrap()
        .read_to_end(&mut again)
        .unwrap();
    assert_eq!(again, bytes, "unchanged");

    let flags = rustix::io::fcntl_getfd(filter.as_fd()).unwrap();
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
    // A sibling the host starts holds no descriptor of it, at any number.
    let mut sibling = std::process::Command::new("/usr/bin/sleep")
        .arg("5")
        .spawn()
        .unwrap();
    let held: Vec<String> = std::fs::read_dir(format!("/proc/{}/fd", sibling.id()))
        .unwrap()
        .flatten()
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .map(|target| target.display().to_string())
        .collect();
    sibling.kill().unwrap();
    sibling.wait().unwrap();
    assert!(
        held.iter().all(|t| !t.contains("oath-syscall-filter")),
        "a sibling inherited the filter: {held:?}"
    );
    assert!(
        std::fs::read_link(filter.path())
            .unwrap()
            .display()
            .to_string()
            .contains("memfd:oath-syscall-filter"),
        "the path names the host's own memfd"
    );
}

/// The bubblewrap backend, given a spec missing what `strip` takes from it:
/// what a host holding a spec it cannot fully enforce launches with.
#[derive(Debug)]
struct Stripped {
    inner: BubblewrapBackend,
    strip: fn(&mut SandboxSpec),
}

#[async_trait]
impl SandboxBackend for Stripped {
    fn kind(&self) -> SandboxBackendKind {
        self.inner.kind()
    }

    async fn probe(&self) -> Result<(), SandboxRefusal> {
        self.inner.probe().await
    }

    async fn prepare(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        let mut spec = spec.clone();
        (self.strip)(&mut spec);
        self.inner.prepare(&spec, bindings).await
    }

    fn spawn(
        &self,
        prepared: &PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
    ) -> std::io::Result<Spawned> {
        self.inner.spawn(prepared, sandbox, cwd, command, stdin)
    }

    fn signal(&self, launcher_pid: u32, signal: ProcessSignal) -> std::io::Result<()> {
        self.inner.signal(launcher_pid, signal)
    }

    async fn stop(&self, child: &mut SandboxedChild) {
        self.inner.stop(child).await;
    }

    fn abandon(&self, child: &mut SandboxedChild) {
        self.inner.abandon(child);
    }
}

impl Lab {
    /// Launch `script` with `backend`, which must refuse it: the refusal is
    /// `RESTRICTION_UNAVAILABLE`, recorded as `sandbox.denied` on the task's
    /// stream, and nothing is registered or run.
    fn refused(&self, backend: Arc<dyn SandboxBackend>, mark: &str) {
        use oath_core::sandbox::SandboxDenialReason;
        use oath_execution::CapabilityError;
        let context = self.context();
        let supervisor = self.supervisor(backend);
        let script = format!("exec sleep {mark}");
        let refused = runtime()
            .block_on(supervisor.run(self.launch(&context, &script)))
            .unwrap_err();
        assert!(
            matches!(
                refused,
                CapabilityError::SandboxDenied {
                    reason: SandboxDenialReason::RestrictionUnavailable
                }
            ),
            "{refused}"
        );
        let reader = self.world.db.reader().unwrap();
        assert!(
            process_repo::list_for_task(&reader, self.world.task_id)
                .unwrap()
                .is_empty(),
            "no process registered"
        );
        assert!(
            oath_store::repository::sandbox::list_for_task(&reader, self.world.task_id)
                .unwrap()
                .is_empty(),
            "no sandbox registered"
        );
        let denied: Vec<_> = self
            .events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::SandboxDenied(d) => Some(d),
                _ => None,
            })
            .collect();
        assert_eq!(denied.len(), 1, "{denied:?}");
        assert_eq!(
            denied[0].reason,
            SandboxDenialReason::RestrictionUnavailable
        );
        assert_eq!(denied[0].task_id, Some(self.world.task_id));
        assert!(sleeping(mark).is_empty(), "the command never ran");
    }
}

#[test]
fn a_host_that_cannot_give_a_sandbox_its_filter_or_its_limits_runs_nothing_and_records_it() {
    // A spec naming no filter, one naming a version this host has no program
    // for, and one missing any cgroup limit are each refused by the real
    // backend before anything runs, and the supervisor records `sandbox.denied`
    // with no process.
    let strips: [fn(&mut SandboxSpec); 6] = [
        |spec| spec.syscall_filter = None,
        |spec| {
            spec.syscall_filter = Some(oath_core::sandbox::SyscallFilter {
                name: oath_core::sandbox::SyscallFilterName::Default,
                version: 2,
            });
        },
        |spec| spec.limits.memory_max_bytes = None,
        |spec| spec.limits.memory_swap_max_bytes = None,
        |spec| spec.limits.tasks_max = None,
        |spec| spec.limits.cpu_weight = None,
    ];
    for (n, strip) in strips.into_iter().enumerate() {
        let lab = Lab::new();
        let backend = Arc::new(Stripped {
            inner: bubblewrap(),
            strip,
        });
        lab.refused(backend, &marker(31 + u32::try_from(n).unwrap()));
    }
}

/// The marker the helper below runs its command with.
const NO_CGROUP_MARK: &str = "3999.71";

/// Where the helper below writes what it saw: set only by the test that
/// runs it, so the helper run any other way does nothing.
const NO_CGROUP_REPORT: &str = "OATH_TEST_NO_CGROUP_REPORT";

#[test]
#[ignore = "run by a_host_without_a_delegated_cgroup_runs_nothing_and_records_it, as the host \
            with none"]
fn a_host_without_a_delegated_cgroup() {
    // In a process given no session bus, so no user manager answers, and
    // started in its parent's cgroup, which holds its parent too, so it is
    // not this host's alone: no subtree, by every step.
    let Some(report) = std::env::var_os(NO_CGROUP_REPORT) else {
        return;
    };
    let refusal = HostSubtree::host().expect_err("no delegated cgroup");
    assert_eq!(
        refusal.reason,
        oath_core::sandbox::SandboxDenialReason::RestrictionUnavailable
    );
    let lab = Lab::new();
    lab.refused(Arc::new(BubblewrapBackend::locate()), NO_CGROUP_MARK);
    std::fs::write(report, refusal.detail).unwrap();
}

#[test]
fn a_host_without_a_delegated_cgroup_runs_nothing_and_records_it() {
    // A host that cannot find or be given a delegated cgroup refuses every
    // launch, recorded as `sandbox.denied`, with no process run. A host's
    // subtree is found once a process, so the host here is this binary run
    // again as the helper above, with no session bus.
    bubblewrap();
    let dir = crate::common::tempdir().unwrap();
    let report = dir.path().join("report");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sandbox_cgroups::a_host_without_a_delegated_cgroup",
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
    assert!(said.contains("no delegated cgroup"), "{said}");
    assert!(sleeping(NO_CGROUP_MARK).is_empty());
}

// ── Sandboxes together ─────────────────────────────────────

/// This host's subtree, or `None`, said, where the machine gives none: a
/// test of what the shared bounds do skips cleanly there, since a host
/// without a delegated cgroup runs no sandbox at all.
fn subtree_or_skip() -> Option<&'static HostSubtree> {
    match HostSubtree::host() {
        Ok(subtree) => Some(subtree),
        // A subtree the machine delegated and the host refused for a reason
        // of its own, its shared child among them, is the host's failure,
        // and fails the test.
        Err(refusal) if !refusal.detail.contains("no delegated cgroup") => {
            panic!("the host refused its delegated subtree: {}", refusal.detail)
        }
        Err(refusal) => {
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "skipped: this host has no delegated cgroup ({}), and runs no sandbox",
                refusal.detail
            );
            None
        }
    }
}

/// A shared bound of the subtree's set lower for one test, and put back.
struct Lowered {
    file: PathBuf,
    was: String,
}

impl Lowered {
    fn set(subtree: &HostSubtree, file: &str, value: &str) -> Self {
        let file = subtree.sandboxes().join(file);
        let was = std::fs::read_to_string(&file).unwrap().trim().to_owned();
        std::fs::write(&file, value).unwrap();
        Self { file, was }
    }
}

impl Drop for Lowered {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.file, &self.was);
    }
}

/// Poll a held process until it ends, for at most sixty seconds.
fn ended(
    runtime: &tokio::runtime::Runtime,
    supervisor: &ProcessSupervisor,
    lab: &Lab,
    process_id: ProcessId,
) -> oath_execution::background::Report {
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let report = supervisor
                    .held()
                    .report(process_id, (&lab.context()).into())
                    .unwrap();
                if report.status.is_terminal() {
                    return report;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the process ended")
    })
}

// (provisional, the numbers): every sandbox's cgroup is made in the subtree's
// one shared child, bounded to three quarters of the machine and 4,096 tasks
// before any is made; the host's leaf asks for 256 MiB kept under pressure
// where its delegation allows.
#[test]
fn every_sandbox_is_made_in_the_shared_child_and_its_bounds_are_the_machines() {
    let Some(subtree) = subtree_or_skip() else {
        return;
    };
    let shared = subtree.sandboxes();
    let read = |file: &str| std::fs::read_to_string(shared.join(file)).unwrap();
    assert_eq!(
        read("memory.max").trim(),
        oath_execution::sandbox::sandboxes_memory_max_bytes().to_string()
    );
    assert_eq!(read("pids.max").trim(), "4096");
    let enabled = read("cgroup.subtree_control");
    for controller in ["memory", "pids", "cpu"] {
        assert!(enabled.contains(controller), "{enabled}");
    }
    match subtree.host_memory_min() {
        Some(min) => assert_eq!(
            std::fs::read_to_string(subtree.path().join("host/memory.min"))
                .unwrap()
                .trim(),
            min.to_string()
        ),
        None => {
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "this subtree's delegation does not allow memory.min: not checked"
            );
        }
    }
    let backend = bubblewrap();
    let mark = marker(41);
    let runtime = runtime();
    let (spawned, _, _) = launched(
        &runtime,
        &backend,
        &format!("echo ready; exec sleep {mark}"),
    );
    assert_eq!(
        spawned.cgroup().unwrap().path().parent(),
        Some(shared.as_path()),
        "in the shared child"
    );
    end(&runtime, spawned);
}

/// Poll a held process until it has written to its stdout, for at most sixty
/// seconds, failing if it ends first.
fn written(
    runtime: &tokio::runtime::Runtime,
    supervisor: &ProcessSupervisor,
    lab: &Lab,
    process_id: ProcessId,
) {
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let report = supervisor
                    .held()
                    .report(process_id, (&lab.context()).into())
                    .unwrap();
                if report.stdout_total > 0 {
                    return;
                }
                assert!(!report.status.is_terminal(), "it ended first: {report:?}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the process wrote");
    });
}

// Several sandboxes, each allocating toward its own bound and within it, are
// held under the shared bound together: the kernel ends the excess sandbox
// whole, recorded MEMORY, and the host is alive and answering, a new sandbox
// running after. The shared bound is lowered for this test, so the machine's
// memory is never taken for real.
//
// Two of the three fit under the shared bound and three do not, and the third
// starts only once the first two hold their memory, so one kill is all the
// bound needs. Three growing at once past a bound none but one fits under
// asked the kernel for kill after kill, and under a loaded machine a slow
// reap let one cascade onto the last of them.
#[test]
fn several_sandboxes_within_their_own_bounds_are_held_under_the_shared_one_and_the_host_goes_on() {
    let Some(subtree) = subtree_or_skip() else {
        return;
    };
    let _lowered = Lowered::set(subtree, "memory.max", &(160u64 << 20).to_string());
    let lab = Lab::new();
    let context = lab.context();
    let shrunk: Arc<dyn SandboxBackend> = Arc::new(Shrunk {
        inner: bubblewrap(),
        memory_max_bytes: Some(128 << 20),
        tasks_max: None,
    });
    let supervisor = lab.supervisor(shrunk);
    let runtime = runtime();
    let script = "python3 -c 'import time; held = b\"x\" * (50 << 20); \
                  print(\"held\", flush=True); time.sleep(8)'";
    let started: Vec<ProcessId> = (0..3)
        .map(|n| {
            let id = runtime
                .block_on(supervisor.start(lab.launch(&context, script)))
                .unwrap()
                .process_id;
            if n < 2 {
                written(&runtime, &supervisor, &lab, id);
            }
            id
        })
        .collect();
    let reports: Vec<_> = started
        .iter()
        .map(|id| ended(&runtime, &supervisor, &lab, *id))
        .collect();
    let by_memory = reports
        .iter()
        .filter(|r| r.limit_reached == Some(LimitReached::Memory))
        .count();
    assert!(by_memory >= 1, "the excess was ended: {reports:?}");
    for report in &reports {
        match report.limit_reached {
            Some(LimitReached::Memory) => {
                assert_eq!(report.status, ProcessStatus::Failed, "{report:?}");
                assert_eq!(
                    lab.process(report.process_id).limit_reached,
                    Some(LimitReached::Memory)
                );
            }
            _ => assert_eq!(report.exit_code, Some(0), "{report:?}"),
        }
    }
    assert!(
        reports.iter().any(|r| r.exit_code == Some(0)),
        "and the rest went on: {reports:?}"
    );
    let events = std::fs::read_to_string(subtree.sandboxes().join("memory.events")).unwrap();
    assert!(
        events
            .lines()
            .any(|l| l.starts_with("oom ") && l != "oom 0"),
        "the shared bound was the one reached: {events}"
    );
    drop(_lowered);
    // The host goes on: a new sandbox runs.
    let after = lab.run(Arc::new(bubblewrap()), "echo after");
    assert_eq!(after.exit_code, Some(0));
    runtime.block_on(supervisor.shutdown());
}

// Tasks across many sandboxes are held under the shared bound, each sandbox
// within its own: a second sandbox's forks are refused once the first holds
// most of the shared count, and the shared child says its bound was reached.
#[test]
fn tasks_across_sandboxes_are_held_under_the_shared_bound() {
    let Some(subtree) = subtree_or_skip() else {
        return;
    };
    let _lowered = Lowered::set(subtree, "pids.max", "48");
    let lab = Lab::new();
    let context = lab.context();
    let supervisor = lab.supervisor(Arc::new(bubblewrap()));
    let runtime = runtime();
    let first = marker(43);
    let holder = runtime
        .block_on(supervisor.start(lab.launch(
            &context,
            &format!("for i in $(seq 30); do sleep {first} & done; wait"),
        )))
        .unwrap()
        .process_id;
    assert!(
        within_twenty_seconds(|| sleeping(&first).len() == 30),
        "the first holds thirty"
    );
    let second = lab.run(
        Arc::new(bubblewrap()),
        "python3 -c '
import os, time
started = 0
for _ in range(30):
    try:
        if os.fork() == 0:
            time.sleep(1)
            os._exit(0)
        started += 1
    except OSError:
        print(\"refused\")
        break
print(\"started\", started)
'",
    );
    let out = match &second.stdout {
        oath_execution::ResultPayload::Inline { text } => text.clone(),
        other => panic!("{other:?}"),
    };
    assert!(out.contains("refused"), "{out}");
    let started: u32 = out
        .lines()
        .find_map(|l| l.strip_prefix("started "))
        .unwrap()
        .parse()
        .unwrap();
    assert!(started < 30, "{out}");
    let events = std::fs::read_to_string(subtree.sandboxes().join("pids.events")).unwrap();
    assert!(
        events
            .lines()
            .any(|l| l.starts_with("max ") && l != "max 0"),
        "{events}"
    );
    runtime.block_on(supervisor.shutdown());
    let _ = holder;
    assert!(within_twenty_seconds(|| sleeping(&first).is_empty()));
}

// (provisional, 500): every process of a sandbox is before the host in the
// kernel's choice under memory pressure, bubblewrap's own and the command's
// alike, raised by the trampoline before it became bubblewrap.
#[test]
fn the_hosts_score_under_memory_pressure_is_below_every_sandboxed_processs() {
    let backend = bubblewrap();
    let mark = marker(47);
    let runtime = runtime();
    let (spawned, _, out) = launched(
        &runtime,
        &backend,
        &format!("cat /proc/self/oom_score_adj; echo ready; exec sleep {mark}"),
    );
    let score = |pid: &str| -> i32 {
        std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let host = score("self");
    let inside: i32 = out.lines().next().unwrap().trim().parse().unwrap();
    assert_eq!(
        inside,
        oath_execution::sandbox::oom_score_adj_above(Some(host))
    );
    assert!(
        inside > host || inside == 1000,
        "{inside} above the host's {host}"
    );
    let cgroup = spawned.cgroup().unwrap().path().to_owned();
    let command = the_command(&mark);
    for pid in std::fs::read_to_string(cgroup.join("cgroup.procs"))
        .unwrap()
        .split_whitespace()
    {
        assert_eq!(score(pid), inside, "every process of the sandbox, {pid}");
    }
    assert_eq!(score(&command.to_string()), inside);
    end(&runtime, spawned);
}

// ── The thread a sandbox is launched ─────

/// A long-running sandbox spawned by `spawn`, which runs on a thread of its
/// own choosing, and its marker.
fn spawned_by(
    runtime: &tokio::runtime::Runtime,
    salt: u32,
    spawn: impl FnOnce(BubblewrapBackend, PreparedSandbox, CommandLine, String) -> Spawned,
) -> (Spawned, String) {
    let backend = bubblewrap();
    let mark = marker(salt);
    let layout = SystemLayout::discover();
    let spec = derive_spec(WorkspaceAccess::Hidden, false, &layout);
    let bindings = HostBindings {
        shared: None,
        tools: None,
        reader: None,
        looked_at: None,
        workspace_root: PathBuf::from("/nonexistent"),
        layout,
        python_runtime: None,
        extensions: Default::default(),
        reserved: Default::default(),
        egress: None,
        masks: None,
        landlock: None,
        toolchain: None,
        files: None,
    };
    let prepared = runtime.block_on(backend.prepare(&spec, &bindings)).unwrap();
    let command = CommandLine {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), format!("exec sleep {mark}")],
    };
    (spawn(backend, prepared, command, mark.clone()), mark)
}

/// Whether the sandbox whose command is `sleep <mark>` is still running a
/// second and a half after its launching thread ended, checked again
/// through that time.
fn outlives_its_thread(mark: &str) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_millis(1500);
    while std::time::Instant::now() < deadline {
        if sleeping(mark).len() != 1 {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

// Bubblewrap's `--die-with-parent` ties a sandbox to the thread that forked it;
// a long-running sandbox launched from a dedicated thread that then exits keeps
// running, every launch being forked from the host's own launcher thread, and
// ends by its stop.
#[test]
fn a_sandbox_launched_from_a_thread_that_exits_keeps_running_until_it_is_stopped() {
    let runtime = runtime();
    let handle = runtime.handle().clone();
    let (spawned, mark) = spawned_by(&runtime, 51, move |backend, prepared, command, mark| {
        std::thread::spawn(move || {
            let _entered = handle.enter();
            let spawned = backend
                .spawn(&prepared, SandboxId::generate(), "/", &command, false)
                .unwrap();
            // The thread lives until the sandbox is built and its command
            // runs, so bubblewrap has asked to die with its parent before
            // the thread ends, as a thread doing more work after a launch
            // would; then it ends.
            assert!(
                within_twenty_seconds(|| sleeping(&mark).len() == 1),
                "it runs"
            );
            spawned
        })
        .join()
        .unwrap()
    });
    assert!(
        within_twenty_seconds(|| sleeping(&mark).len() == 1),
        "it runs"
    );
    assert!(
        outlives_its_thread(&mark),
        "it outlived the thread that asked for it"
    );
    end(&runtime, spawned);
    assert!(sleeping(&mark).is_empty(), "and ended by its stop");
}

// One launched from the blocking pool keeps running past the pool thread's
// keep-alive, once that thread has gone, and ends when it is dropped.
#[test]
fn a_sandbox_launched_from_the_blocking_pool_outlives_the_pools_thread_and_ends_when_dropped() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_keep_alive(Duration::from_millis(100))
        .enable_all()
        .build()
        .unwrap();
    let (tid_sender, tid) = std::sync::mpsc::channel();
    let spawned_on = runtime.handle().clone();
    let (spawned, mark) = spawned_by(&runtime, 53, move |backend, prepared, command, _| {
        spawned_on
            .block_on(spawned_on.spawn_blocking(move || {
                // `<pid>/task/<tid>`, this thread's own.
                let own = std::fs::read_link("/proc/thread-self").unwrap();
                tid_sender
                    .send(own.file_name().unwrap().to_string_lossy().into_owned())
                    .unwrap();
                backend
                    .spawn(&prepared, SandboxId::generate(), "/", &command, false)
                    .unwrap()
            }))
            .unwrap()
    });
    let tid = tid.recv().unwrap();
    assert!(
        within_twenty_seconds(|| !Path::new(&format!("/proc/self/task/{tid}")).exists()),
        "the pool's thread went past its keep-alive"
    );
    assert!(outlives_its_thread(&mark), "the sandbox outlived it");
    let cgroup = spawned.cgroup().unwrap().path().to_owned();
    let entered = runtime.enter();
    drop(spawned);
    drop(entered);
    assert!(
        within_twenty_seconds(|| sleeping(&mark).is_empty() && !cgroup.exists()),
        "ended when dropped"
    );
}

// The launcher thread every sandbox is forked from is one thread of the host's,
// the same for every launch.
#[test]
fn every_launch_is_forked_from_one_launcher_thread() {
    let backend = bubblewrap();
    let runtime = runtime();
    let (first, _, _) = launched(&runtime, &backend, "echo ready; exec sleep 30");
    let (second, _, _) = launched(&runtime, &backend, "echo ready; exec sleep 30");
    let launchers: Vec<u32> = std::fs::read_dir("/proc/self/task")
        .unwrap()
        .flatten()
        .filter(|task| {
            std::fs::read_to_string(task.path().join("comm"))
                .is_ok_and(|comm| comm.trim() == "oath-sandbox-la")
        })
        .filter_map(|task| task.file_name().to_str()?.parse().ok())
        .collect();
    assert_eq!(launchers.len(), 1, "{launchers:?}");
    for spawned in [&first, &second] {
        let launcher = spawned.child.id().unwrap();
        let parent: u32 = std::fs::read_to_string(format!("/proc/{launcher}/status"))
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("PPid:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(parent, std::process::id(), "a child of the host process");
    }
    end(&runtime, first);
    end(&runtime, second);
}
