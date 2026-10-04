//! Long-running processes, in real sandboxes.
//!
//! A started process is registered as an `exec` is, held by the supervisor,
//! read from a cursor, written to, signalled and stopped, by the agent that
//! started it and nobody else; it ends with its host, and a host that finds
//! one its predecessor left records it `LOST`.

mod common;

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
    BubblewrapBackend, CapabilityContext, CapabilityError, ProcessSupervisor, WorkspaceRoot,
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
        let authorization = self.process.authorize_start(&self.context)?;
        Ok(self
            .process
            .start_authorized(
                authorization,
                &StartRequest {
                    argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
                    cwd: None,
                },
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
            .control_authorized(authorization, &control)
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
    // disclosed.
    let lab = Lab::with(EVERYTHING);
    runtime().block_on(async {
        let id = lab.start("while true; do sleep 0.05; done").await.unwrap();
        let mut stranger = lab.context;
        stranger.agent_id = lab.world.ids.next_id();
        // The stranger holds no grant of its own, so authority refuses first;
        // the ownership check is the supervisor's, asked directly.
        assert!(lab.supervisor.held().report(id, stranger.agent_id).is_err());
        assert!(
            lab.supervisor
                .held()
                .write(id, stranger.agent_id, b"x", false)
                .await
                .is_err()
        );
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
        for _ in 0..oath_execution::background::MAX_RUNNING_PER_SESSION {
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

#[test]
fn a_host_that_starts_records_what_its_predecessor_left_as_lost() {
    // Nothing supervised it once its host stopped.
    let lab = Lab::with(EVERYTHING);
    let id = {
        let rt = runtime();
        let id = rt
            .block_on(lab.start("while true; do sleep 0.05; done"))
            .unwrap();
        // The host goes away without ending it: its runtime is dropped, and
        // the sandbox dies with its parent.
        drop(rt);
        id
    };
    assert_eq!(
        lab.recorded(id).status,
        ProcessStatus::Running,
        "still recorded running"
    );
    let lost = oath_execution::background::recover_processes(
        &lab.world.db,
        &lab.world.writer,
        lab.world.clock.as_ref(),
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
            .report(id, lab.context.agent_id)
            .unwrap()
            .status,
        ProcessStatus::Lost
    );
    assert!(
        successor
            .held()
            .report(id, lab.world.ids.next_id())
            .is_err(),
        "and nobody else can"
    );
}
