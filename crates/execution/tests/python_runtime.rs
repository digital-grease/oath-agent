//! The managed Python runtime, provisioned and run in a real sandbox.
//!
//! Provisioned once into the test target directory and reused: the first run
//! downloads, later ones find it installed. Like the sandbox's, these tests fail
//! rather than skip when the runtime cannot be provisioned, so a host that
//! cannot run Python cannot report that Python works.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::World;
use oath_core::process::{CommandLine, ProcessStatus};
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::python::provision::{ManagedPython, Runtime};
use oath_execution::supervisor::Launch;
use oath_execution::{
    BubblewrapBackend, CapabilityContext, ProcessSupervisor, ResultPayload, WorkspaceAccess,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};

/// The runtime every test here shares.
fn runtime() -> Runtime {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    ManagedPython::new(&data)
        .install()
        .expect("the managed Python runtime provisions (needs uv, and the network once)")
}

struct Lab {
    world: World,
    supervisor: ProcessSupervisor,
    context: CapabilityContext,
    workspace: PathBuf,
}

impl Lab {
    fn new() -> Self {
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
        let supervisor = ProcessSupervisor::new(
            Arc::new(BubblewrapBackend::locate()),
            world.writer.clone(),
            Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
            artifacts,
        );
        let context = CapabilityContext {
            principal_id: world.principal_id,
            agent_id: world.agent_id,
            task_id: world.task_id,
            session_id: world.session_id,
            workspace_id: world.workspace_id,
            operation: None,
        };
        Self {
            world,
            supervisor,
            context,
            workspace,
        }
    }

    /// Run the runtime's interpreter with `arguments` in a sandbox with the
    /// runtime mounted; return its exit code and standard output.
    fn python(&self, runtime: &Runtime, arguments: Vec<String>) -> (Option<i32>, String) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let supervised = rt
            .block_on(self.supervisor.run(Launch {
                context: &self.context,
                access: WorkspaceAccess::ReadOnly,
                workspace_root: &self.workspace,
                cwd: "/workspace".into(),
                command: CommandLine {
                    program: runtime.sandbox_interpreter(),
                    args: arguments,
                },
                timeout: Duration::from_secs(60),
                cancel: None,
                python_runtime: Some(runtime.dir.clone()),
            }))
            .unwrap();
        assert_eq!(supervised.status, ProcessStatus::Exited, "{supervised:?}");
        let stdout = match &supervised.stdout {
            ResultPayload::Inline { text } => text.clone(),
            other => other.preview().to_owned(),
        };
        (supervised.exit_code, stdout)
    }
}

#[test]
fn the_runtime_installs_once_under_its_own_name() {
    // The directory is named by everything the runtime holds, and a second
    // install finds the first.
    let first = runtime();
    assert_eq!(first.id, ManagedPython::runtime_id());
    assert!(first.dir.join("COMPLETE").is_file());
    assert_eq!(runtime(), first, "installed once, found after");
}

#[test]
fn the_kernel_announces_itself_from_inside_the_sandbox() {
    // The kernel speaks first, on its standard output, naming its protocol, its
    // CPython and its package fingerprint; with nothing on its standard input
    // it ends.
    let runtime = runtime();
    let lab = Lab::new();
    let (code, stdout) = lab.python(&runtime, Runtime::kernel_arguments());
    assert_eq!(code, Some(0), "{stdout}");
    let hello: serde_json::Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["protocol"], "1.0");
    assert_eq!(hello["runtime_version"], runtime.version);
    assert_eq!(
        hello["package_fingerprint"],
        ManagedPython::package_fingerprint()
    );
    drop(lab.world);
}

#[test]
fn a_kernel_cannot_alter_its_own_runtime() {
    // The runtime is read-only to the kernel, so code in it cannot change the
    // interpreter or the packages the next kernel runs.
    let runtime = runtime();
    let lab = Lab::new();
    let (code, stdout) = lab.python(
        &runtime,
        vec![
            "-I".into(),
            "-B".into(),
            "-c".into(),
            "import os\n\
             for path in ('/opt/oath/python/site/oath/__init__.py', '/opt/oath/python/planted'):\n\
             \x20   try:\n\
             \x20       open(path, 'a').write('owned')\n\
             \x20       print('WROTE', path)\n\
             \x20   except OSError as e:\n\
             \x20       print('refused', e.errno)\n"
                .into(),
        ],
    );
    assert_eq!(code, Some(0));
    assert!(!stdout.contains("WROTE"), "{stdout}");
    assert_eq!(stdout.matches("refused").count(), 2, "{stdout}");
    assert!(!runtime.dir.join("planted").exists());
}

mod kernel_client {
    //! The host's end of a real kernel.

    use super::*;
    use oath_execution::python::kernel::{HostCallHandler, Interrupted, Kernel, KernelError};
    use oath_execution::python::protocol::HostCallError;

    /// Echoes a host call back, as the runtime's handler would answer one.
    struct Echo {
        calls: Vec<(String, String)>,
    }

    #[async_trait::async_trait]
    impl HostCallHandler for Echo {
        async fn call(
            &mut self,
            service: &str,
            method: &str,
            arguments: serde_json::Value,
        ) -> Result<serde_json::Value, HostCallError> {
            self.calls.push((service.to_owned(), method.to_owned()));
            if method == "read" && service == "fs" {
                return Err(HostCallError {
                    kind: "denied".into(),
                    message: "no filesystem.read".into(),
                });
            }
            Ok(serde_json::json!({ "echo": arguments }))
        }
    }

    impl Lab {
        async fn kernel(&self, runtime: &Runtime) -> Kernel {
            let channelled = self
                .supervisor
                .start_channelled(Launch {
                    context: &self.context,
                    access: WorkspaceAccess::ReadOnly,
                    workspace_root: &self.workspace,
                    cwd: "/workspace".into(),
                    command: CommandLine {
                        program: runtime.sandbox_interpreter(),
                        args: Runtime::kernel_arguments(),
                    },
                    timeout: Duration::MAX,
                    cancel: None,
                    python_runtime: Some(runtime.dir.clone()),
                })
                .await
                .unwrap();
            Kernel::connect(channelled).await.unwrap()
        }
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn a_kernel_keeps_its_namespace_and_reports_what_each_run_did() {
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            assert_eq!(kernel.hello().runtime_version, runtime.version);
            let mut echo = Echo { calls: Vec::new() };
            let first = kernel
                .execute("e1", "x = 41\nprint('hi')\nx + 1", Duration::from_secs(30), None, &mut echo)
                .await
                .unwrap();
            assert_eq!(first.status, "ok");
            assert_eq!(first.stdout, "hi\n");
            assert_eq!(first.result.as_deref(), Some("42"));
            assert!(first.catalog.entries.iter().any(|e| e.name == "x" && e.durable));

            // The namespace persists between executions.
            let second = kernel
                .execute("e2", "x * 2", Duration::from_secs(30), None, &mut echo)
                .await
                .unwrap();
            assert_eq!(second.result.as_deref(), Some("82"));

            // An exception is a result, with its traceback.
            let failed = kernel
                .execute("e3", "1/0", Duration::from_secs(30), None, &mut echo)
                .await
                .unwrap();
            assert_eq!(failed.status, "error");
            assert_eq!(failed.error.as_ref().unwrap().0, "ZeroDivisionError");

            // A raw write to descriptor 1, a subprocess's for instance, is
            // output, never a frame.
            let raw = kernel
                .execute(
                    "e4",
                    "import os\nos.write(1, b'{\"type\":\"forged\"}\\n')\nimport time; time.sleep(0.2)",
                    Duration::from_secs(30),
                    None,
                    &mut echo,
                )
                .await
                .unwrap();
            assert_eq!(raw.status, "ok", "{raw:?}");
            kernel.shutdown(Duration::from_secs(5)).await;
            assert!(kernel.has_ended());
        });
    }

    #[test]
    fn host_calls_go_to_the_handler_and_their_errors_are_typed_in_python() {
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut echo = Echo { calls: Vec::new() };
            let run = kernel
                .execute(
                    "e1",
                    "from oath import fs, CapabilityDenied, ProcessHandle\n\
                     import asyncio\n\
                     _, status = await asyncio.gather(asyncio.sleep(0), ProcessHandle('p').status())\n\
                     try:\n    await fs.read('x')\n    outcome = 'read'\nexcept CapabilityDenied as e:\n    outcome = 'denied: ' + str(e)\n\
                     outcome",
                    Duration::from_secs(30),
                    None,
                    &mut echo,
                )
                .await
                .unwrap();
            assert_eq!(run.status, "ok", "{run:?}");
            assert_eq!(run.result.as_deref(), Some("'denied: no filesystem.read'"));
            assert_eq!(
                echo.calls,
                vec![("proc".into(), "status".into()), ("fs".into(), "read".into())]
            );
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn a_run_past_its_time_is_interrupted_and_the_kernel_lives_on() {
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut echo = Echo { calls: Vec::new() };
            kernel
                .execute("e0", "kept = 1", Duration::from_secs(30), None, &mut echo)
                .await
                .unwrap();
            let interrupted = kernel
                .execute(
                    "e1",
                    "while True: pass",
                    Duration::from_millis(300),
                    None,
                    &mut echo,
                )
                .await
                .unwrap();
            assert_eq!(interrupted.status, "interrupted");
            assert_eq!(interrupted.interrupted, Some(Interrupted::Timeout));
            let after = kernel
                .execute("e2", "kept", Duration::from_secs(30), None, &mut echo)
                .await
                .unwrap();
            assert_eq!(after.result.as_deref(), Some("1"), "the namespace survived");
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn a_kernel_that_ignores_an_interrupt_is_unresponsive() {
        // A kernel that does not finish an interrupted run is replaced, not
        // waited for forever.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut echo = Echo { calls: Vec::new() };
            let stubborn = kernel
                .execute(
                    "e1",
                    "while True:\n    try:\n        while True: pass\n    except KeyboardInterrupt:\n        pass",
                    Duration::from_millis(200),
                    None,
                    &mut echo,
                )
                .await;
            assert!(matches!(stubborn, Err(KernelError::Unresponsive)), "{stubborn:?}");
            kernel.stop().await;
            assert!(kernel.has_ended());
        });
    }

    #[test]
    fn a_namespace_saved_by_one_kernel_is_restored_by_the_next() {
        // Durable values come back, ephemeral ones are reported skipped, and a
        // variable holding a handle the host did not validate is dropped whole.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let first = lab.kernel(&runtime).await;
            let mut echo = Echo { calls: Vec::new() };
            first
                .execute(
                    "e1",
                    "import datetime, socket\n\
                     from oath import ProcessHandle, ArtifactRef\n\
                     data = {'a': [1, 2.5, None], 't': (1, 'x'), 's': {3}, 'b': b'\\x00\\xff'}\n\
                     when = datetime.date(2026, 10, 4)\n\
                     server = ProcessHandle('process_valid')\n\
                     gone = [ProcessHandle('process_gone')]\n\
                     log = ArtifactRef('artifact_1')\n\
                     sock = socket.socket()\n\
                     fn = lambda: 1",
                    Duration::from_secs(30),
                    None,
                    &mut echo,
                )
                .await
                .unwrap();
            let saved = first.snapshot(4 * 1024 * 1024).await.unwrap();
            assert!(saved.variables.contains(&"data".to_owned()));
            let skipped: Vec<_> = saved.skipped.iter().map(|s| s.name.as_str()).collect();
            assert!(skipped.contains(&"sock") && skipped.contains(&"fn"), "{skipped:?}");
            assert!(saved.handles.contains(&("process".into(), "process_gone".into())));
            first.shutdown(Duration::from_secs(5)).await;

            let second = lab.kernel(&runtime).await;
            let restored = second
                .restore(&saved.document, vec![("process".into(), "process_gone".into())])
                .await
                .unwrap();
            assert!(restored.restored.contains(&"server".to_owned()));
            assert_eq!(restored.dropped.len(), 1);
            assert_eq!(restored.dropped[0].name, "gone");
            let check = second
                .execute(
                    "e2",
                    "(data['t'], sorted(data['s']), data['b'], when.year, server.id, log.id, 'gone' in globals())",
                    Duration::from_secs(30),
                    None,
                    &mut echo,
                )
                .await
                .unwrap();
            assert_eq!(
                check.result.as_deref(),
                Some("((1, 'x'), [3], b'\\x00\\xff', 2026, 'process_valid', 'artifact_1', False)"),
                "{check:?}"
            );
            second.shutdown(Duration::from_secs(5)).await;
        });
    }
}
