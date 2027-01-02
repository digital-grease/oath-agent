//! Long-running processes, in real sandboxes.
//!
//! A started process is registered as an `exec` is, held by the supervisor,
//! read from a cursor, written to, signalled and stopped, by the agent that
//! started it and nobody else; it ends with its host, and a host that finds
//! one its predecessor left records it `LOST`.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::World;
use oath_core::capability::{
    Capability, CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
    GrantStatus, GrantSubject, ResourceScope,
};
use oath_core::ids::{GrantId, PolicyRuleId, ProcessId};
use oath_core::process::ProcessStatus;
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::capability::process::{
    ControlOutcome, LocalProcess, ProcessCapability, ProcessControl, StartRequest,
};
use oath_execution::sandbox::ProcessSignal;
use oath_execution::{
    BubblewrapBackend, CapabilityContext, CapabilityError, ProcessSupervisor, Unjournaled,
    WorkspaceRoot,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::process as process_repo;

struct Lab {
    world: World,
    context: CapabilityContext,
    supervisor: Arc<ProcessSupervisor>,
    process: LocalProcess,
}

const EVERYTHING: &[&str] = &[
    "filesystem.read",
    "filesystem.create",
    "filesystem.write",
    "filesystem.delete",
    "filesystem.rename",
    "process.spawn_background",
    "process.signal",
];

impl Lab {
    fn with(capabilities: &[&str]) -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .unwrap(),
        );
        let context = CapabilityContext {
            principal_id: world.principal_id,
            agent_id: world.agent_id,
            task_id: world.task_id,
            session_id: world.session_id,
            workspace_id: world.workspace_id,
            operation: None,
        };
        let grants = capabilities
            .iter()
            .map(|name| grant(&context, name, world.ids.next_id()))
            .collect();
        let broker = Arc::new(world.broker(grants));
        let supervisor = Arc::new(ProcessSupervisor::new(
            Arc::new(BubblewrapBackend::locate()),
            world.writer.clone(),
            Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
            artifacts,
        ));
        let process = LocalProcess::new(
            WorkspaceRoot::open(&workspace).unwrap(),
            broker,
            Arc::clone(&supervisor),
        );
        Self {
            world,
            context,
            supervisor,
            process,
        }
    }

    async fn start(&self, script: &str) -> Result<ProcessId, CapabilityError> {
        let authorization = self
            .process
            .authorize_start(&self.context, &Default::default())?;
        Ok(self
            .process
            .start_authorized(
                authorization,
                &StartRequest {
                    elevation: Default::default(),
                    argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
                    cwd: None,
                },
                &mut Unjournaled,
            )
            .await?
            .process_id)
    }

    async fn control(
        &self,
        context: &CapabilityContext,
        control: ProcessControl,
    ) -> Result<ControlOutcome, CapabilityError> {
        let authorization = self.process.authorize_control(context, &control)?;
        self.process
            .control_authorized(authorization, &control, &mut Unjournaled)
            .await
    }

    /// Read until standard output holds `wanted`, from the start.
    async fn wait_for_output(&self, process_id: ProcessId, wanted: &str) -> String {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let read = self
                .control(
                    &self.context,
                    ProcessControl::Read {
                        process_id,
                        stdout_from: 0,
                        stderr_from: 0,
                        max_bytes: None,
                    },
                )
                .await
                .unwrap();
            let ControlOutcome::Read { stdout, .. } = read else {
                panic!("{read:?}");
            };
            if stdout.text.contains(wanted) {
                return stdout.text;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "never saw {wanted:?}; saw {:?}",
                stdout.text
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn status(&self, process_id: ProcessId) -> oath_execution::background::Report {
        match self
            .control(&self.context, ProcessControl::Status { process_id })
            .await
            .unwrap()
        {
            ControlOutcome::Report(report) => report,
            other => panic!("{other:?}"),
        }
    }

    fn recorded(&self, process_id: ProcessId) -> oath_core::process::Process {
        process_repo::get(&self.world.db.reader().unwrap(), process_id)
            .unwrap()
            .unwrap()
    }
}

fn grant(context: &CapabilityContext, capability: &str, id: GrantId) -> CapabilityGrant {
    CapabilityGrant {
        id,
        principal_id: context.principal_id,
        subject: GrantSubject::Agent(context.agent_id),
        capability: capability.parse::<Capability>().unwrap(),
        resource_scope: ResourceScope::Workspace {
            workspace_id: context.workspace_id,
        },
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: PolicyRuleId::generate(),
        },
        reason: "long-running process test".into(),
        parent_grant_id: None,
        lifetime: GrantLifetime::Session,
        delegation_policy: DelegationPolicy::default(),
        created_at: Timestamp::UNIX_EPOCH,
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn a_started_process_is_read_written_to_and_stopped() {
    // Start, read from a cursor, write standard input, and stop; each end
    // recorded.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let id = lab
            .start("echo ready; read line; echo \"got $line\"; while true; do sleep 0.05; done")
            .await
            .unwrap();
        assert_eq!(
            lab.recorded(id).status,
            ProcessStatus::Running,
            "registered"
        );
        lab.wait_for_output(id, "ready").await;

        lab.control(
            &lab.context,
            ProcessControl::Stdin {
                process_id: id,
                data: "hello\n".into(),
                close: false,
            },
        )
        .await
        .unwrap();
        lab.wait_for_output(id, "got hello").await;

        // A cursor reads on from where the last read ended.
        let ControlOutcome::Read { stdout, .. } = lab
            .control(
                &lab.context,
                ProcessControl::Read {
                    process_id: id,
                    stdout_from: 6,
                    stderr_from: 0,
                    max_bytes: None,
                },
            )
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(stdout.from, 6);
        assert_eq!(stdout.text, "got hello\n");

        let stopped = lab
            .control(
                &lab.context,
                ProcessControl::Stop {
                    process_id: id,
                    grace_ms: Some(200),
                },
            )
            .await
            .unwrap();
        let ControlOutcome::Report(report) = stopped else {
            panic!()
        };
        assert!(
            matches!(
                report.status,
                ProcessStatus::Exited | ProcessStatus::Cancelled
            ),
            "{report:?}"
        );
        let recorded = lab.recorded(id);
        assert!(recorded.status.is_terminal(), "{recorded:?}");
        assert!(recorded.stdout_artifact_id.is_some(), "its output was kept");
    });
}

#[test]
fn a_process_that_exits_reports_its_code_and_keeps_its_output() {
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let id = lab.start("echo done; exit 7").await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let report = lab.status(id).await;
            if report.status != ProcessStatus::Running {
                assert_eq!(report.status, ProcessStatus::Exited);
                assert_eq!(report.exit_code, Some(7));
                assert_eq!(report.artifacts.len(), 1, "stdout only; stderr was empty");
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(lab.recorded(id).exit_code, Some(7));
        // Its output is still readable after its end.
        assert!(lab.wait_for_output(id, "done").await.contains("done"));
    });
}

#[test]
fn a_signal_reaches_the_command_not_only_its_launcher() {
    // The command traps it and exits with its own code.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let id = lab
            .start("trap 'echo bye; exit 3' TERM; echo armed; while true; do sleep 0.05; done")
            .await
            .unwrap();
        lab.wait_for_output(id, "armed").await;
        lab.control(
            &lab.context,
            ProcessControl::Signal {
                process_id: id,
                signal: ProcessSignal::Terminate,
            },
        )
        .await
        .unwrap();
        lab.wait_for_output(id, "bye").await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while lab.status(id).await.status == ProcessStatus::Running {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(lab.status(id).await.exit_code, Some(3));
    });
}

#[test]
fn another_agents_process_is_not_found() {
    // Only the agent that started it may act on it, and another's is not
    // disclosed. Nor is its own from another folder: a task given to an agent
    // program works in a view of its own in the name of the agent that
    // delegated it, and neither reaches the other's.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let id = lab.start("while true; do sleep 0.05; done").await.unwrap();
        let (mut another, mut elsewhere) = (lab.context, lab.context);
        another.agent_id = lab.world.ids.next_id();
        elsewhere.workspace_id = lab.world.ids.next_id();
        // Neither holds a grant of its own, so authority refuses first; the
        // ownership check is the supervisor's, asked directly.
        for stranger in [another, elsewhere] {
            let stranger = (&stranger).into();
            let held = lab.supervisor.held();
            assert!(held.report(id, stranger).is_err());
            assert!(held.write(id, stranger, b"x", false).await.is_err());
        }
        lab.supervisor.shutdown().await;
    });
}

#[test]
fn starting_needs_spawn_background_and_stopping_needs_signal() {
    let without_start = Lab::with(&["filesystem.read"]);
    let refused = runtime().block_on(without_start.start("true")).unwrap_err();
    assert!(refused.is_denial(), "{refused}");

    let without_signal = Lab::with(&["process.spawn_background"]);
    runtime().block_on(async {
        let id = without_signal
            .start("while true; do sleep 0.05; done")
            .await
            .unwrap();
        let refused = without_signal
            .control(
                &without_signal.context,
                ProcessControl::Stop {
                    process_id: id,
                    grace_ms: Some(0),
                },
            )
            .await
            .unwrap_err();
        assert!(refused.is_denial(), "{refused}");
        without_signal.supervisor.shutdown().await;
    });
}

#[test]
fn a_session_runs_a_bounded_number_and_a_stopping_host_ends_them_all() {
    // At most eight running per session; a host that stops ends its processes
    // CANCELLED and records each.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let mut started = Vec::new();
        for _ in 0..oath_execution::background::MAX_RUNNING {
            started.push(lab.start("while true; do sleep 0.05; done").await.unwrap());
        }
        let ninth = lab.start("true").await.unwrap_err();
        assert!(
            matches!(ninth, CapabilityError::InvalidArguments { .. }),
            "{ninth}"
        );

        lab.supervisor.shutdown().await;
        for id in started {
            assert_eq!(lab.recorded(id).status, ProcessStatus::Cancelled);
        }
    });
}

/// A copy of `like`'s record as a host that crashed while it ran would have
/// left it: started, and never ended.
fn left_running_by_a_crashed_host(lab: &Lab, like: ProcessId) -> ProcessId {
    use oath_core::event::{DomainEvent, NewEvent, ProcessStarted, StreamRef};
    let reader = lab.world.db.reader().unwrap();
    let mut left = process_repo::get(&reader, like).unwrap().unwrap();
    let mut sandbox = oath_store::repository::sandbox::get(&reader, left.sandbox_id)
        .unwrap()
        .unwrap();
    drop(reader);
    sandbox.id = lab.world.ids.next_id();
    sandbox.status = oath_core::sandbox::SandboxStatus::Active;
    sandbox.ended_at = None;
    left.id = lab.world.ids.next_id();
    left.sandbox_id = sandbox.id;
    left.status = ProcessStatus::Running;
    left.ended_at = None;
    left.exit_code = None;
    left.stdout_artifact_id = None;
    left.stderr_artifact_id = None;
    lab.world
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::task(left.task_id.unwrap()),
                left.started_at,
                DomainEvent::ProcessStarted(ProcessStarted {
                    applied_syscall_filter: None,
                    process_id: left.id,
                    sandbox_id: left.sandbox_id,
                    backend: sandbox.backend,
                    spec_digest: sandbox.spec_digest.clone(),
                    command: left.command.clone(),
                    lifecycle_class: left.lifecycle_class,
                    operation_id: left.operation_id,
                }),
            )
            .agent(left.owner_agent_id.unwrap())
            .task(left.task_id.unwrap())
            .build(),
            vec![
                oath_store::StateMutation::InsertSandbox(Box::new(sandbox)),
                oath_store::StateMutation::InsertProcess(Box::new(left.clone())),
            ],
        )
        .unwrap();
    left.id
}

#[test]
fn a_supervisor_that_is_dropped_records_its_processes_ended() {
    // A process's end is recorded even when the async runtime supervising it
    // stops before asking it to end: the child is killed as the task is
    // dropped, and leaving it recorded RUNNING would be false.
    let lab = Lab::with(EVERYTHING);
    let rt = runtime();
    let id = rt
        .block_on(async {
            let id = lab
                .start("echo kept; while true; do sleep 0.05; done")
                .await?;
            lab.wait_for_output(id, "kept").await;
            Ok::<_, CapabilityError>(id)
        })
        .unwrap();
    drop(rt);
    let recorded = lab.recorded(id);
    assert_eq!(recorded.status, ProcessStatus::Cancelled);
    assert!(recorded.ended_at.is_some());
    assert!(
        recorded.stdout_artifact_id.is_some(),
        "what it wrote is kept"
    );
}

#[test]
fn a_host_that_starts_records_what_its_predecessor_left_as_lost() {
    // Nothing supervised it once its host stopped.
    let lab = Lab::with(EVERYTHING);
    let started = {
        let rt = runtime();
        let id = rt
            .block_on(lab.start("while true; do sleep 0.05; done"))
            .unwrap();
        drop(rt);
        id
    };
    // A dropped async runtime is not a crash: the supervising task is
    // dropped, the sandbox is killed with it, and its end is recorded.
    assert_eq!(lab.recorded(started).status, ProcessStatus::Cancelled);

    // A host that crashed runs no destructors, and leaves its process
    // recorded running: as this record, written as a predecessor wrote it.
    let id = left_running_by_a_crashed_host(&lab, started);
    assert_eq!(
        lab.recorded(id).status,
        ProcessStatus::Running,
        "still recorded running"
    );
    let lost = oath_execution::background::recover_processes(
        &lab.world.db,
        &lab.world.writer,
        lab.world.clock.as_ref(),
        &oath_store::DeferredCause::none(),
    )
    .unwrap();
    assert_eq!(lost, vec![id]);
    let recorded = lab.recorded(id);
    assert_eq!(recorded.status, ProcessStatus::Lost);
    assert!(recorded.ended_at.is_some());
    // Its owner can still ask after it, from its record, on the new host.
    let successor = ProcessSupervisor::new(
        Arc::new(BubblewrapBackend::locate()),
        lab.world.writer.clone(),
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Arc::new(
            LocalCasArtifactStore::open(
                lab.world.dir.path().join("artifacts"),
                lab.world.db.clone(),
                lab.world.clock.clone(),
            )
            .unwrap(),
        ),
    );
    assert_eq!(
        successor
            .held()
            .report(id, (&lab.context).into())
            .unwrap()
            .status,
        ProcessStatus::Lost
    );
    assert!(
        successor
            .held()
            .report(
                id,
                oath_execution::background::Starter {
                    agent_id: lab.world.ids.next_id(),
                    workspace_id: lab.context.workspace_id,
                }
            )
            .is_err(),
        "and nobody else can"
    );
}

/// The host processes whose command line names `marker`: a sandbox's init,
/// which carries its command's arguments, and the command.
fn host_processes_naming(marker: &str) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
            std::fs::read(entry.path().join("cmdline"))
                .is_ok_and(|line| String::from_utf8_lossy(&line).contains(marker))
                .then_some(pid)
        })
        .collect()
}

impl Lab {
    /// Another host over the same store: a supervisor holding nothing, and
    /// the process capability through it.
    fn another_host(&self) -> LocalProcess {
        let grants = EVERYTHING
            .iter()
            .map(|name| grant(&self.context, name, self.world.ids.next_id()))
            .collect();
        let supervisor = Arc::new(ProcessSupervisor::new(
            Arc::new(BubblewrapBackend::locate()),
            self.world.writer.clone(),
            Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
            Arc::new(
                LocalCasArtifactStore::open(
                    self.world.dir.path().join("artifacts"),
                    self.world.db.clone(),
                    self.world.clock.clone(),
                )
                .unwrap(),
            ),
        ));
        LocalProcess::new(
            WorkspaceRoot::open(self.world.dir.path().join("workspace")).unwrap(),
            Arc::new(self.world.broker(grants)),
            supervisor,
        )
    }
}

#[test]
fn a_host_whose_runtime_stops_as_it_starts_a_process_leaves_no_sandbox_running() {
    // A sandbox never outlives the host that started it. A process started and
    // then dropped with its async runtime, as
    // `a_host_that_starts_records_what_its_predecessor_left_as_lost` drops one,
    // had its sandbox ended by killing bubblewrap alone. Dropped while
    // bubblewrap was still building the sandbox, before its init had asked to
    // die with it, the init lived on with nobody supervising it, after the test
    // and its host had gone, and went on to run the command. Here the drop is
    // swept across the first milliseconds after a launch, and the host is
    // checked after the command would have started.
    let lab = Lab::with(EVERYTHING);
    let marker = format!("{}.53", 7000 + std::process::id() % 1000);
    for step in 0..60_u64 {
        // A host of its own each time: a dropped host's processes still
        // count against the session's bound on the supervisor that held them.
        let host = lab.another_host();
        let rt = runtime();
        rt.block_on(async {
            let authorization = host.authorize_start(&lab.context, &Default::default())?;
            host.start_authorized(
                authorization,
                &StartRequest {
                    elevation: Default::default(),
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        format!("exec sleep {marker}"),
                    ],
                    cwd: None,
                },
                &mut Unjournaled,
            )
            .await
        })
        .unwrap();
        std::thread::sleep(Duration::from_micros(step * 100));
        drop(rt);
    }
    std::thread::sleep(Duration::from_millis(1_500));
    let left = host_processes_naming(&marker);
    for pid in &left {
        // Not left running by the test that found it.
        let _ = std::process::Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status();
    }
    assert!(
        left.is_empty(),
        "{} processes of sandboxes outlived the hosts that started them",
        left.len()
    );
}

/// Counts the marks it is asked for, and notes what was true at each: how
/// many processes the store had registered, and whether the command had run.
struct Watching {
    db: Arc<oath_store::Database>,
    task: oath_core::ids::TaskId,
    ran: std::path::PathBuf,
    /// At each mark: processes registered, and whether the command had run.
    marks: Vec<(usize, bool)>,
}

impl oath_execution::DispatchMark for Watching {
    fn dispatched(
        &mut self,
        files: Vec<oath_core::event::DispatchedFile>,
    ) -> oath_execution::CapabilityResult<()> {
        assert!(files.is_empty(), "only a patch names files");
        let registered = process_repo::list_for_task(&self.db.reader().unwrap(), self.task)
            .unwrap()
            .len();
        self.marks.push((registered, self.ran.exists()));
        Ok(())
    }
}

/// A ledger that refuses the mark.
struct Refusing;

impl oath_execution::DispatchMark for Refusing {
    fn dispatched(
        &mut self,
        _files: Vec<oath_core::event::DispatchedFile>,
    ) -> oath_execution::CapabilityResult<()> {
        Err(CapabilityError::UnsupportedOperation {
            detail: "the ledger refused the mark".to_owned(),
        })
    }
}

impl Lab {
    fn watching(&self) -> Watching {
        Watching {
            db: Arc::clone(&self.world.db),
            task: self.world.task_id,
            ran: self.world.dir.path().join("workspace/ran"),
            marks: Vec::new(),
        }
    }

    async fn start_marked(
        &self,
        script: &str,
        mark: &mut dyn oath_execution::DispatchMark,
    ) -> Result<ProcessId, CapabilityError> {
        let authorization = self
            .process
            .authorize_start(&self.context, &Default::default())?;
        Ok(self
            .process
            .start_authorized(
                authorization,
                &StartRequest {
                    elevation: Default::default(),
                    argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
                    cwd: None,
                },
                mark,
            )
            .await?
            .process_id)
    }

    async fn control_marked(
        &self,
        control: ProcessControl,
        mark: &mut dyn oath_execution::DispatchMark,
    ) -> Result<ControlOutcome, CapabilityError> {
        let authorization = self.process.authorize_control(&self.context, &control)?;
        self.process
            .control_authorized(authorization, &control, mark)
            .await
    }
}

#[test]
fn a_process_is_marked_dispatched_once_registered_and_before_it_runs() {
    // The supervisor's record comes first, so a record says the process
    // may have started; the mark comes next, the last commit before the spawn.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let mut mark = lab.watching();
        let id = lab
            .start_marked("touch ran; echo ready; sleep 30", &mut mark)
            .await
            .unwrap();
        lab.wait_for_output(id, "ready").await;
        assert_eq!(mark.marks, vec![(1, false)]);
        assert!(lab.world.dir.path().join("workspace/ran").exists());
        lab.supervisor.shutdown().await;
    });
}

#[test]
fn a_process_whose_mark_is_refused_is_never_spawned() {
    // Nothing is sent whose dispatch the ledger does not hold. The registration
    // stands, ended `FAILED`, as a launch that never ran.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let refused = lab
            .start_marked("touch ran; sleep 30", &mut Refusing)
            .await
            .unwrap_err();
        assert!(
            matches!(refused, CapabilityError::UnsupportedOperation { .. }),
            "{refused}"
        );
        let recorded =
            process_repo::list_for_task(&lab.world.db.reader().unwrap(), lab.world.task_id)
                .unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].status, ProcessStatus::Failed);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!lab.world.dir.path().join("workspace/ran").exists());
    });
}

#[test]
fn what_acts_on_a_process_is_marked_and_what_reads_it_is_not() {
    // A write to its input, a signal and a stop leave the host; a read and a
    // status change nothing.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let id = lab
            .start("trap '' HUP; echo ready; while true; do sleep 0.05; done")
            .await
            .unwrap();
        lab.wait_for_output(id, "ready").await;
        let count = |control: ProcessControl| {
            let lab = &lab;
            async move {
                let mut mark = lab.watching();
                lab.control_marked(control, &mut mark).await.unwrap();
                mark.marks.len()
            }
        };
        assert_eq!(count(ProcessControl::Status { process_id: id }).await, 0);
        assert_eq!(
            count(ProcessControl::Read {
                process_id: id,
                stdout_from: 0,
                stderr_from: 0,
                max_bytes: None,
            })
            .await,
            0
        );
        assert_eq!(
            count(ProcessControl::Stdin {
                process_id: id,
                data: "x\n".into(),
                close: false,
            })
            .await,
            1
        );
        assert_eq!(
            count(ProcessControl::Signal {
                process_id: id,
                signal: ProcessSignal::Hangup,
            })
            .await,
            1
        );
        assert_eq!(
            count(ProcessControl::Stop {
                process_id: id,
                grace_ms: Some(100),
            })
            .await,
            1
        );

        // A write the ledger would not mark never reaches it.
        let id = lab
            .start("echo ready; read line; echo \"got $line\"; sleep 30")
            .await
            .unwrap();
        lab.wait_for_output(id, "ready").await;
        let refused = lab
            .control_marked(
                ProcessControl::Stdin {
                    process_id: id,
                    data: "hello\n".into(),
                    close: false,
                },
                &mut Refusing,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            refused,
            CapabilityError::UnsupportedOperation { .. }
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!lab.wait_for_output(id, "ready").await.contains("got hello"));
        lab.supervisor.shutdown().await;
    });
}

#[test]
fn a_held_processs_end_is_told_once_its_end_is_recorded() {
    // The execution layer tells the runtime of an end, after `process.ended`
    // commits, so a turn woken by it finds the end in the store.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let mut endings = lab.supervisor.endings();
        let id = lab.start("exit 4").await.unwrap();
        let told = tokio::time::timeout(Duration::from_secs(20), endings.recv())
            .await
            .expect("an end is told")
            .unwrap();
        assert_eq!(told.process_id, id);
        assert_eq!(told.session_id, lab.context.session_id);
        assert_eq!(told.agent_id, lab.context.agent_id);
        assert_eq!(told.status, ProcessStatus::Exited);
        let recorded = lab.recorded(id);
        assert_eq!(recorded.status, ProcessStatus::Exited, "recorded first");
        assert_eq!(recorded.exit_code, Some(4));
    });
}

#[test]
fn a_wait_reports_each_process_it_names_and_whether_any_has_ended() {
    // Under `process.status`'s grant, for the processes the caller started; it
    // waits for nothing itself, and says whether any named has ended, which is
    // when the runtime's turn stops waiting.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let running = lab.start("while true; do sleep 0.05; done").await.unwrap();
        let ended = lab.start("exit 2").await.unwrap();
        while !lab.recorded(ended).status.is_terminal() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let wait = |process_ids: Vec<ProcessId>| ProcessControl::Wait { process_ids };
        let authorization = lab
            .process
            .authorize_control(&lab.context, &wait(vec![running]))
            .unwrap();
        assert!(!lab.process.any_ended(&authorization, &[running]).unwrap());
        assert!(
            lab.process
                .any_ended(&authorization, &[running, ended, running])
                .unwrap()
        );
        let ControlOutcome::Reports(reports) = lab
            .control(&lab.context, wait(vec![running, ended, running]))
            .await
            .unwrap()
        else {
            panic!("a wait reports");
        };
        assert_eq!(reports.len(), 2, "each process once, in the order named");
        assert_eq!(reports[0].status, ProcessStatus::Running);
        assert_eq!(reports[1].status, ProcessStatus::Exited);
        assert_eq!(reports[1].exit_code, Some(2));

        // Another agent's is not found, as for a status; and a wait names at
        // least one and at most a bound.
        let mut stranger = oath_execution::background::Starter::from(&lab.context);
        stranger.agent_id = lab.world.ids.next_id();
        assert!(lab.supervisor.held().report(running, stranger).is_err());
        assert!(
            lab.process
                .any_ended(&authorization, &[lab.world.ids.next_id()])
                .is_err()
        );
        assert!(lab.control(&lab.context, wait(Vec::new())).await.is_err());
        let too_many = (0..=oath_execution::capability::process::MAX_WAITED)
            .map(|_| lab.world.ids.next_id())
            .collect();
        assert!(lab.control(&lab.context, wait(too_many)).await.is_err());
        lab.supervisor.shutdown().await;
    });
}

/// Wait until what `kept` printed, both its streams, holds `wanted`.
async fn printed(kept: &oath_execution::background::OfPerson, wanted: &str) -> String {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let look = kept.look(Some(0), usize::MAX);
            if look.text.contains(wanted) {
                return look.text;
            }
            kept.more_than(look.total).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("it never printed {wanted:?}"))
}

// Its session's person sees both its streams as they came, types to it and stops it, with no grant
// of their own; the agent that asks after it is told that they did, and so is a host that holds it
// no more. One that ends as it is asked to is stopped by them all the same, with its own code.
#[tokio::test(flavor = "multi_thread")]
async fn its_person_sees_types_to_and_stops_what_an_agent_keeps_running() {
    let lab = Lab::with(EVERYTHING);
    let id = lab
        .start(
            "trap 'echo bye; exit 3' TERM; echo out; sleep 0.3; echo err >&2; sleep 0.3; \
             while read -r line; do echo \"got $line\"; done",
        )
        .await
        .unwrap();
    let kept = lab.supervisor.held().of_person(id).unwrap();
    let seen = printed(&kept, "err").await;
    assert!(
        seen.find("out").unwrap() < seen.find("err").unwrap(),
        "{seen}"
    );
    kept.type_in(b"a word\n", None, false).await.unwrap();
    printed(&kept, "got a word").await;
    assert_eq!(kept.last_line(), "got a word");
    let backend = lab.supervisor.backend().as_ref();
    let report = kept.stop(backend, Duration::from_secs(10)).await;
    assert!(report.by_person, "{report:?}");
    assert_eq!(report.exit_code, Some(3));
    assert!(kept.look(None, 100).text.contains("bye"));
    let ControlOutcome::Report(told) = lab
        .control(&lab.context, ProcessControl::Status { process_id: id })
        .await
        .unwrap()
    else {
        panic!("a status is a report")
    };
    assert!(told.by_person);
    let recorded = process_repo::get(&lab.world.db.reader().unwrap(), id)
        .unwrap()
        .unwrap();
    assert!(recorded.by_person);
    assert_eq!(recorded.status, ProcessStatus::Exited);

    // One its agent stops, or that ends by itself, is stopped by nobody else.
    let own = lab.start("exec sleep 60").await.unwrap();
    let stopped = lab
        .control(
            &lab.context,
            ProcessControl::Stop {
                process_id: own,
                grace_ms: Some(0),
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(&stopped, ControlOutcome::Report(r) if !r.by_person),
        "{stopped:?}"
    );
    let ended = lab.start("exit 1").await.unwrap();
    let kept = lab.supervisor.held().of_person(ended).unwrap();
    while !kept.report().status.is_terminal() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!kept.stop_now().await.by_person);
}

// A secret its person types unseen is taken out of what the program prints of it from then on, on
// either stream, as one it was given is, in what its agent reads and in what is kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_secret_typed_unseen_is_taken_out_of_what_is_printed_of_it() {
    let lab = Lab::with(EVERYTHING);
    let id = lab
        .start(
            "read -r word; echo \"said $word\"; echo \"and $word\" >&2; \
             printf %s \"$word\" | base64; echo done; exec sleep 60",
        )
        .await
        .unwrap();
    let kept = lab.supervisor.held().of_person(id).unwrap();
    let secret = "correct-horse-battery";
    kept.type_in(
        format!("{secret}\n").as_bytes(),
        Some(secret.as_bytes()),
        false,
    )
    .await
    .unwrap();
    let seen = printed(&kept, "done").await;
    let whole = lab.wait_for_output(id, "done").await;
    let encoded = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(secret)
    };
    for text in [&seen, &whole] {
        assert!(!text.contains(secret), "{text}");
        assert!(!text.contains(&encoded[..encoded.len() - 4]), "{text}");
        assert!(text.contains("said [secret redacted]"), "{text}");
    }
    let said = format!("{kept:?}");
    assert!(!said.contains(secret), "{said}");
}

// A program that reads none of its input holds nobody who writes to it: its person and its agent
// are each told, within the time it is given, and it can still be stopped.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_does_not_read_holds_nobody_who_writes() {
    let lab = Lab::with(EVERYTHING);
    let id = lab.start("exec sleep 60").await.unwrap();
    let kept = lab.supervisor.held().of_person(id).unwrap();
    let began = std::time::Instant::now();
    let much = vec![b'x'; 200 * 1024];
    let (person, agent) = tokio::join!(
        kept.type_in(&much, None, false),
        lab.control(
            &lab.context,
            ProcessControl::Stdin {
                process_id: id,
                data: "y".repeat(1_000),
                close: false,
            },
        )
    );
    let took = began.elapsed();
    assert!(took < Duration::from_secs(25), "{took:?}");
    let error = person.unwrap_err();
    assert!(
        matches!(&error, oath_execution::background::HeldError::NotReading { taken, given, .. }
            if *given == much.len() && *taken > 0 && taken < given),
        "{error}"
    );
    let told = agent.unwrap_err().to_string();
    assert!(told.contains("is not reading its standard input"), "{told}");
    assert!(kept.stop_now().await.by_person);
}

// A signal it may survive is who ended it where it ends of it, and an agent's that it outlived does
// not hide that its person stopped it later.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_that_ends_it_is_whose_it_was_and_one_it_outlives_is_nobodys() {
    let lab = Lab::with(EVERYTHING);
    let backend = lab.supervisor.backend().as_ref();
    let id = lab
        .start("trap 'exit 7' INT; echo up; while :; do sleep 0.05; done")
        .await;
    let kept = lab.supervisor.held().of_person(id.unwrap()).unwrap();
    printed(&kept, "up").await;
    kept.signal(backend, ProcessSignal::Interrupt).unwrap();
    tokio::time::timeout(Duration::from_secs(20), kept.more_than(u64::MAX))
        .await
        .unwrap();
    let report = kept.report();
    assert_eq!(
        (report.by_person, report.exit_code),
        (true, Some(7)),
        "{report:?}"
    );

    let id = lab
        .start("trap 'echo no' TERM; echo up; while :; do sleep 0.05; done")
        .await
        .unwrap();
    let kept = lab.supervisor.held().of_person(id).unwrap();
    printed(&kept, "up").await;
    lab.control(
        &lab.context,
        ProcessControl::Signal {
            process_id: id,
            signal: ProcessSignal::Terminate,
        },
    )
    .await
    .unwrap();
    printed(&kept, "no").await;
    let report = kept.stop(backend, Duration::from_millis(200)).await;
    assert!(report.by_person, "{report:?}");
    assert_eq!(report.status, ProcessStatus::Cancelled);
}

// A burst as it ends is read whole by whoever follows it, and not its last words alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_burst_as_it_ends_is_read_whole_by_whoever_follows_it() {
    let lab = Lab::with(EVERYTHING);
    let id = lab
        .start("head -c 2000000 /dev/zero | tr '\\0' x; echo; echo done")
        .await
        .unwrap();
    let kept = lab.supervisor.held().of_person(id).unwrap();
    kept.more_than(u64::MAX).await;
    assert!(kept.report().status.is_terminal());
    let (mut from, mut read) = (0, 0);
    loop {
        let look = kept.look(Some(from), usize::MAX);
        assert_eq!(look.skipped, 0);
        read += look.text.len();
        if look.to == look.total {
            break;
        }
        from = look.to;
    }
    assert_eq!(read, 2_000_000 + 1 + "done\n".len());
}

// A secret in two pieces on one stream, something on the other between them, is not let go by half
// into what its person sees: each stream is scrubbed by itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_secret_printed_in_two_pieces_is_not_shown_by_its_halves() {
    let lab = Lab::with(EVERYTHING);
    let id = lab
        .start(
            "read -r word; printf %s \"${word%-battery}\"; echo between >&2; sleep 0.3; \
             printf '%s\\n' \"${word#correct-horse}\"; echo done; exec sleep 60",
        )
        .await
        .unwrap();
    let kept = lab.supervisor.held().of_person(id).unwrap();
    let secret = "correct-horse-battery";
    kept.type_in(
        format!("{secret}\n").as_bytes(),
        Some(secret.as_bytes()),
        false,
    )
    .await
    .unwrap();
    let seen = printed(&kept, "done").await;
    assert!(seen.contains("between"), "{seen}");
    assert!(seen.contains("[secret redacted]"), "{seen}");
    for half in ["correct", "horse", "battery"] {
        assert!(!seen.contains(half), "{seen}");
    }
}

// A host that stops while one its person is stopping has its time to end records that they did.
#[test]
fn a_host_that_stops_as_its_person_stops_one_records_who_did() {
    let runtime = || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let lab = Lab::with(EVERYTHING);
    let rt = runtime();
    let id = rt.block_on(async {
        let id = lab
            .start("trap 'echo no' TERM; echo up; while :; do sleep 0.05; done")
            .await
            .unwrap();
        let kept = lab.supervisor.held().of_person(id).unwrap();
        printed(&kept, "up").await;
        let supervisor = Arc::clone(&lab.supervisor);
        tokio::spawn(async move {
            let kept = supervisor.held().of_person(id).unwrap();
            let long = Duration::from_secs(600);
            kept.stop(supervisor.backend().as_ref(), long).await
        });
        printed(&kept, "no").await;
        id
    });
    drop(rt);
    let recorded = process_repo::get(&lab.world.db.reader().unwrap(), id)
        .unwrap()
        .unwrap();
    assert!(recorded.status.is_terminal(), "{recorded:?}");
    assert!(recorded.by_person, "{recorded:?}");
}
