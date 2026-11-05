//! The managed Python runtime, provisioned and run in a real sandbox.
//!
//! Provisioned once into the test target directory and reused: the first run
//! downloads, later ones find it installed. Like the sandbox's, these tests fail
//! rather than skip when the runtime cannot be provisioned, so a host that
//! cannot run Python cannot report that Python works.

use crate::common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::World;
use oath_core::process::{CommandLine, ProcessStatus};
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::python::provision::{ManagedPython, Runtime};
use oath_execution::python::skill_env::{
    Environment, SANDBOX_SKILL_ENVIRONMENT, SkillEnvironments,
};
use oath_execution::sandbox::ExtensionMount;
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
        self.run_in(
            runtime,
            runtime.sandbox_interpreter(),
            arguments,
            Vec::new(),
        )
    }

    /// Run `program` with `arguments` in a sandbox with the runtime and
    /// `extensions` mounted; return its exit code and standard output.
    fn run_in(
        &self,
        runtime: &Runtime,
        program: String,
        arguments: Vec<String>,
        extensions: Vec<ExtensionMount>,
    ) -> (Option<i32>, String) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let supervised = rt
            .block_on(self.supervisor.run(Launch {
                elevated: oath_execution::supervisor::Elevated::none(),
                context: &self.context,
                access: WorkspaceAccess::ReadOnly,
                workspace_root: &self.workspace,
                cwd: "/workspace".into(),
                command: CommandLine {
                    program,
                    args: arguments,
                },
                timeout: Duration::from_secs(60),
                cancel: None,
                python_runtime: Some(runtime.dir.clone()),
                extensions,
                dispatch: None,
                protection: Default::default(),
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

/// `six`, pinned and hashed: a small dependency with one module, for an
/// environment that holds something the runtime does not.
const SIX: &str = "six==1.17.0 \\
    --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 \\
    --hash=sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81
";

#[test]
fn a_skills_environment_holds_its_requirements_and_runs_only_inside_its_sandbox() {
    // An environment is made on the managed runtime, named by its digest, holds
    // what its requirements pin, and is made against the runtime as a skill's
    // sandbox mounts it. The kernel's runtime does not gain the dependency.
    let runtime = runtime();
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    let digest: oath_core::artifact::ContentDigest =
        "blake3:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
            .parse()
            .unwrap();
    let environments = SkillEnvironments::new(&data);
    let made = environments
        .install(&runtime, &digest, SIX.as_bytes())
        .expect("the environment is made (needs the network once, for six)");
    assert_eq!(environments.installed(&digest), Some(made.clone()));
    assert!(
        std::fs::read_link(made.dir.join("bin/python"))
            .unwrap()
            .starts_with("/opt/oath/python"),
        "linked to the runtime as mounted"
    );
    let config = std::fs::read_to_string(made.dir.join("pyvenv.cfg")).unwrap();
    assert!(
        !config.contains(&*runtime.dir.to_string_lossy()),
        "{config}"
    );

    let lab = Lab::new();
    let (code, stdout) = lab.run_in(
        &runtime,
        Environment::sandbox_interpreter(),
        vec![
            "-I".into(),
            "-B".into(),
            "-c".into(),
            "import six, sys; print(six.__version__, sys.prefix)".into(),
        ],
        vec![ExtensionMount::environment(
            SANDBOX_SKILL_ENVIRONMENT,
            &made.dir,
        )],
    );
    assert_eq!(code, Some(0), "{stdout}");
    assert_eq!(stdout.trim(), format!("1.17.0 {SANDBOX_SKILL_ENVIRONMENT}"));

    let (code, stdout) = lab.python(
        &runtime,
        vec![
            "-I".into(),
            "-c".into(),
            "import importlib.util; print(importlib.util.find_spec('six') is None)".into(),
        ],
    );
    assert_eq!(
        (code, stdout.trim()),
        (Some(0), "True"),
        "the runtime is unchanged"
    );
    drop(lab.world);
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
    assert_eq!(
        hello["protocol"],
        oath_execution::python::protocol::PROTOCOL_VERSION
    );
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
            _stop: tokio::sync::watch::Receiver<bool>,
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
                    elevated: oath_execution::supervisor::Elevated::none(),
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
                    extensions: Vec::new(),
                    dispatch: None,
                    protection: Default::default(),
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
    fn a_kernel_that_ignores_an_interrupt_is_unresponsive_and_what_it_had_printed_is_kept() {
        // A kernel that does not finish an interrupted run is replaced, not
        // waited for forever. What the execution had received before then is
        // kept, said to be partial.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut echo = Echo { calls: Vec::new() };
            let stubborn = kernel
                .execute(
                    "e1",
                    "import sys\nprint('before')\nprint('on stderr', file=sys.stderr)\n\
                     while True:\n    try:\n        while True: pass\n    except KeyboardInterrupt:\n        pass",
                    Duration::from_millis(200),
                    None,
                    &mut echo,
                )
                .await;
            let Err(KernelError::Unresponsive {
                partial: Some(partial),
            }) = &stubborn
            else {
                panic!("unresponsive, keeping what it had received: {stubborn:?}");
            };
            assert_eq!(partial.status, "unresponsive");
            assert_eq!(partial.interrupted, Some(Interrupted::Timeout));
            assert_eq!(partial.stdout, "before\n");
            assert_eq!(partial.stdout_total, 7);
            assert_eq!(partial.stderr, "on stderr\n");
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
            first.shutdown(Duration::from_secs(5)).await;

            let second = lab.kernel(&runtime).await;
            let restored = second
                // An allowlist: what the host validated comes back, and
                // nothing else does.
                .restore(
                    &saved.document,
                    vec![
                        ("process".into(), "process_valid".into()),
                        ("artifact".into(), "artifact_1".into()),
                    ],
                )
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

    /// Answers each call as the test says: slowly, hugely, or only once told
    /// to stop.
    struct Scripted {
        delay: Duration,
        stopped: bool,
    }

    #[async_trait::async_trait]
    impl HostCallHandler for Scripted {
        async fn call(
            &mut self,
            _service: &str,
            method: &str,
            _arguments: serde_json::Value,
            mut stop: tokio::sync::watch::Receiver<bool>,
        ) -> Result<serde_json::Value, HostCallError> {
            match method {
                "big" => Ok(serde_json::Value::String("x".repeat(2 * 1024 * 1024))),
                "until_stopped" => {
                    let stopped = tokio::time::timeout(
                        Duration::from_secs(30),
                        stop.wait_for(|raised| *raised),
                    )
                    .await;
                    self.stopped = matches!(stopped, Ok(Ok(_)));
                    Err(HostCallError {
                        kind: "failed".into(),
                        message: "cancelled before it finished".into(),
                    })
                }
                _ => {
                    tokio::time::sleep(self.delay).await;
                    Ok(serde_json::json!({ "late": true }))
                }
            }
        }
    }

    fn scripted() -> Scripted {
        Scripted {
            delay: Duration::from_millis(300),
            stopped: false,
        }
    }

    async fn run(
        kernel: &Kernel,
        id: &str,
        code: &str,
        handler: &mut dyn HostCallHandler,
    ) -> oath_execution::python::kernel::Execution {
        kernel
            .execute(id, code, Duration::from_secs(20), None, handler)
            .await
            .unwrap()
    }

    #[test]
    fn a_host_call_its_own_code_gives_up_on_leaves_the_kernel_serving() {
        // Sweep finding C1: the answer to a call the code cancelled
        // (`asyncio.wait_for`) arrives later and has nowhere to go. It is
        // dropped, and the kernel's reader lives on.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut slow = scripted();
            let first = run(
                &kernel,
                "e1",
                "import asyncio, oath\n\
                 try:\n    await asyncio.wait_for(oath.fs.search('x'), 0.05)\n\
                 except asyncio.TimeoutError:\n    pass\n\
                 await asyncio.sleep(0.6)\n\
                 'gave up'",
                &mut slow,
            )
            .await;
            assert_eq!(first.result.as_deref(), Some("'gave up'"), "{first:?}");
            let second = run(&kernel, "e2", "1 + 1", &mut slow).await;
            assert_eq!(
                second.result.as_deref(),
                Some("2"),
                "the kernel still serves"
            );
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn a_result_or_argument_too_large_for_a_frame_fails_the_call_not_the_kernel() {
        // Sweep finding C3: the channel's frame bound is the call's to meet,
        // in both directions, and the kernel survives either.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut handler = scripted();
            let ran = run(
                &kernel,
                "e1",
                "import oath\n\
                 said = []\n\
                 for arguments in ({}, {'a': 'y' * 2_000_000}):\n    \
                     try:\n        \
                         await oath._channel.call('fs', 'big', arguments)\n        \
                         said.append('got')\n    \
                     except oath.OathError as e:\n        \
                         said.append(e.kind)\n\
                 said",
                &mut handler,
            )
            .await;
            assert_eq!(
                ran.result.as_deref(),
                Some("['failed', 'invalid_arguments']"),
                "{ran:?}"
            );
            let next = run(&kernel, "e2", "1 + 1", &mut handler).await;
            assert_eq!(next.result.as_deref(), Some("2"));
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn an_interrupt_wakes_a_blocking_call() {
        // An interrupt is a real SIGINT, so code blocked in a sleep is
        // interrupted at its timeout, not given up on after the grace.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut handler = scripted();
            let started = std::time::Instant::now();
            let ran = kernel
                .execute(
                    "e1",
                    "import time\ntime.sleep(120)",
                    Duration::from_millis(300),
                    None,
                    &mut handler,
                )
                .await
                .expect("interrupted, not unresponsive");
            assert_eq!(ran.status, "interrupted");
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "{:?}",
                started.elapsed()
            );
            let next = run(&kernel, "e2", "1 + 1", &mut handler).await;
            assert_eq!(next.result.as_deref(), Some("2"));
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn an_interrupt_that_arrives_before_its_execution_begins_still_interrupts_it() {
        // Sweep finding C6. Driven over the kernel's channel directly, with
        // the interrupt sent before the execution it names, which a host can
        // do whenever a cancellation is already raised: the kernel keeps it,
        // and the execution is interrupted as it begins rather than run.
        use std::io::{BufRead as _, Write as _};
        let runtime = runtime();
        let site = runtime.dir.join("site");
        /// The kernel, ended and waited for when dropped, so a failed
        /// assertion leaves it running no longer.
        struct Ended(std::process::Child);
        impl Drop for Ended {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut kernel = Ended(
            std::process::Command::new(runtime.dir.join(&runtime.interpreter))
                .args([
                    "-I",
                    "-B",
                    "-c",
                    &format!(
                        "import sys, runpy; sys.path.insert(0, {:?}); \
                     runpy.run_module('oath_kernel', run_name='__main__')",
                        site.display().to_string()
                    ),
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut to = kernel.0.stdin.take().unwrap();
        let mut from = std::io::BufReader::new(kernel.0.stdout.take().unwrap());
        let mut next = || {
            let mut line = String::new();
            from.read_line(&mut line).unwrap();
            serde_json::from_str::<serde_json::Value>(&line).unwrap()
        };
        assert_eq!(next()["type"], "hello");
        let started = std::time::Instant::now();
        writeln!(to, r#"{{"type":"interrupt","execution_id":"early"}}"#).unwrap();
        writeln!(
            to,
            r#"{{"type":"execute","execution_id":"early","code":"import time\ntime.sleep(5)"}}"#
        )
        .unwrap();
        let completed = loop {
            let frame = next();
            if frame["type"] == "execution_completed" {
                break frame;
            }
        };
        assert_eq!(completed["status"], "interrupted");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        drop(kernel);
    }

    #[test]
    fn output_written_to_a_descriptor_belongs_to_the_execution_that_wrote_it() {
        // Sweep finding C7: what a cell writes to descriptor 1 directly, or a
        // subprocess does, at its very end, is that execution's output.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut handler = scripted();
            for round in 0..10 {
                let ran = run(
                    &kernel,
                    &format!("raw{round}"),
                    &format!(
                        "import os, subprocess\n\
                         subprocess.run(['/bin/sh', '-c', 'echo sub{round}'])\n\
                         os.write(1, b'END{round}\\n')"
                    ),
                    &mut handler,
                )
                .await;
                assert!(
                    ran.stdout.contains(&format!("sub{round}"))
                        && ran.stdout.contains(&format!("END{round}")),
                    "round {round}: {:?}",
                    ran.stdout
                );
            }
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn a_host_call_is_held_to_its_executions_time() {
        // Sweep finding C8: a call still running at the execution's timeout
        // is told to stop, answered, and the code interrupted.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut handler = scripted();
            let started = std::time::Instant::now();
            let ran = kernel
                .execute(
                    "e1",
                    "import oath\nawait oath._channel.call('proc', 'until_stopped', {})",
                    Duration::from_millis(500),
                    None,
                    &mut handler,
                )
                .await
                .unwrap();
            assert!(handler.stopped, "the call was told to stop");
            assert_eq!(ran.interrupted, Some(Interrupted::Timeout));
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{:?}",
                started.elapsed()
            );
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn a_document_that_cannot_be_read_restores_nothing() {
        // Sweep finding D5: never a partial namespace presented as empty.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut handler = scripted();
            let document = serde_json::json!({
                "format": "oath.kernel.snapshot/1",
                "variables": { "first": 1, "broken": { "$bytes": "!!not base64" } }
            })
            .to_string();
            let restored = kernel.restore(&document, Vec::new()).await.unwrap();
            assert!(restored.failure.is_some(), "{restored:?}");
            assert!(restored.restored.is_empty());
            let check = run(&kernel, "e1", "'first' in globals()", &mut handler).await;
            assert_eq!(check.result.as_deref(), Some("False"));
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn a_save_keeps_exact_types_only_and_counts_bytes() {
        // Sweep finding D9: a subclass restored as its base would change
        // silently, and the bound is on bytes, not characters.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut handler = scripted();
            run(
                &kernel,
                "e1",
                "from collections import defaultdict, OrderedDict, Counter\n\
                 tally = defaultdict(int)\n\
                 ordered = OrderedDict(a=1)\n\
                 counted = Counter('abc')\n\
                 plain = {'a': 1}\n\
                 euros = '\u{20ac}' * 400_000",
                &mut handler,
            )
            .await;
            let saved = kernel.snapshot(1024 * 1024).await.unwrap();
            let reason = |name: &str| {
                saved
                    .skipped
                    .iter()
                    .find(|s| s.name == name)
                    .map(|s| s.reason)
            };
            use oath_core::kernel::SkipReason;
            assert_eq!(reason("tally"), Some(SkipReason::NotDurable));
            assert_eq!(reason("ordered"), Some(SkipReason::NotDurable));
            assert_eq!(reason("counted"), Some(SkipReason::NotDurable));
            // 400,000 characters, 1.2 MB: past a 1 MiB bound.
            assert_eq!(reason("euros"), Some(SkipReason::TooLarge));
            assert_eq!(saved.variables, vec!["plain".to_owned()]);
            assert!(saved.document.len() < 1024 * 1024);
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn a_kernel_whose_save_is_replaced_by_its_code_is_bounded() {
        // Sweep finding S3: the kernel runs the user's code, which can
        // replace the code that saves. A save that never ends, or sends more
        // than was asked for, ends in an error the caller acts on.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut handler = scripted();
            run(
                &kernel,
                "e1",
                "import oath_kernel.snapshot as s\n\
                 s.save = lambda *a: ('x' * 3_000_000, [], [], 0)",
                &mut handler,
            )
            .await;
            let oversized = kernel.snapshot(64 * 1024).await;
            assert!(
                matches!(oversized, Err(KernelError::Protocol(_))),
                "{oversized:?}"
            );
            kernel.stop().await;

            let kernel = lab.kernel(&runtime).await;
            run(
                &kernel,
                "e1",
                "import oath_kernel.snapshot as s, time\n\
                 s.save = lambda *a: time.sleep(600)",
                &mut handler,
            )
            .await;
            let hung = kernel
                .snapshot_within(64 * 1024, Duration::from_secs(1))
                .await;
            assert!(
                matches!(hung, Err(KernelError::Unresponsive { partial: None })),
                "{hung:?}"
            );
            kernel.stop().await;
        });
    }

    /// Answers every call, keeping the process id each named: what reached
    /// the host while the execution it was handed to ran.
    struct Recorder {
        named: Vec<String>,
    }

    #[async_trait::async_trait]
    impl HostCallHandler for Recorder {
        async fn call(
            &mut self,
            _service: &str,
            _method: &str,
            arguments: serde_json::Value,
            _stop: tokio::sync::watch::Receiver<bool>,
        ) -> Result<serde_json::Value, HostCallError> {
            self.named
                .push(arguments["process_id"].as_str().unwrap_or("?").to_owned());
            Ok(serde_json::json!({ "status": "RUNNING" }))
        }
    }

    fn recorder() -> Recorder {
        Recorder { named: Vec::new() }
    }

    #[test]
    fn an_interrupted_executions_code_never_resumes_inside_the_next_one() {
        // As built (amended after the sweep): an interrupt that lands while
        // IPython's loop waits leaves the cell's task pending on it. The kernel
        // cancels it before it reports the execution's end, so nothing it does
        // reaches the host as the next execution's, and what its `finally` asks
        // as it unwinds is refused, not done.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut first = recorder();
            let interrupted = kernel
                .execute(
                    "e1",
                    "import asyncio\n\
                     from oath import ProcessHandle\n\
                     made = 0\n\
                     try:\n    \
                         for i in range(1000):\n        \
                             await asyncio.sleep(0.05)\n        \
                             await ProcessHandle('from_e1_%d' % i).status()\n        \
                             made += 1\n\
                     finally:\n    \
                         try:\n        \
                             await ProcessHandle('cleanup_e1').status()\n        \
                             cleanup = 'done'\n    \
                         except Exception as e:\n        \
                             cleanup = type(e).__name__",
                    Duration::from_millis(400),
                    None,
                    &mut first,
                )
                .await
                .unwrap();
            assert_eq!(interrupted.status, "interrupted", "{interrupted:?}");
            assert!(
                first.named.iter().all(|n| n.starts_with("from_e1_")),
                "the unwinding's call was refused, not done: {:?}",
                first.named
            );
            let mut second = recorder();
            let next = run(
                &kernel,
                "e2",
                "import asyncio\nbefore = made\nawait asyncio.sleep(1.0)\n(made == before, cleanup)",
                &mut second,
            )
            .await;
            assert_eq!(
                next.result.as_deref(),
                Some("(True, 'HostError')"),
                "{next:?}"
            );
            assert_eq!(
                second.named,
                Vec::<String>::new(),
                "no call of the first execution's reached the host as the second's"
            );
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    #[test]
    fn a_task_an_execution_leaves_running_is_cancelled_and_never_acts_for_the_next() {
        // As built (amended after the sweep): a task the code made and did not
        // await is cancelled as its execution ends, which the code is told. One
        // that catches its cancellation and goes on keeps naming the execution
        // it was made in, so the host refuses what it asks while a later
        // execution runs.
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut first = recorder();
            let left = run(
                &kernel,
                "e1",
                "import asyncio\n\
                 from oath import ProcessHandle\n\
                 ticks = 0\n\
                 async def poll():\n    \
                     global ticks\n    \
                     while True:\n        \
                         await asyncio.sleep(0.05)\n        \
                         await ProcessHandle('from_poll').status()\n        \
                         ticks += 1\n\
                 async def stubborn():\n    \
                     while True:\n        \
                         try:\n            \
                             await asyncio.sleep(0.05)\n            \
                             await ProcessHandle('from_stubborn').status()\n        \
                         except asyncio.CancelledError:\n            \
                             pass\n        \
                         except Exception:\n            \
                             pass\n\
                 background = asyncio.create_task(poll())\n\
                 kept = asyncio.create_task(stubborn())\n\
                 await asyncio.sleep(0.3)",
                &mut first,
            )
            .await;
            assert_eq!(left.status, "ok", "{left:?}");
            assert!(
                left.stderr
                    .contains("2 asyncio task(s) this execution left running were cancelled")
                    && left.stderr.contains("1 did not finish"),
                "the code is told: {left:?}"
            );
            assert!(
                first.named.iter().any(|n| n == "from_poll"),
                "{:?}",
                first.named
            );
            let mut second = recorder();
            let next = run(
                &kernel,
                "e2",
                "import asyncio\nbefore = ticks\nawait asyncio.sleep(1.0)\n\
                 (ticks == before, background.cancelled(), kept.done())",
                &mut second,
            )
            .await;
            assert_eq!(
                next.result.as_deref(),
                Some("(True, True, False)"),
                "{next:?}"
            );
            assert_eq!(
                second.named,
                Vec::<String>::new(),
                "a task of the first execution's never acts as the second's"
            );
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    // A thread carries the execution it was started in, as a task does. One an
    // ended execution left running calls the host while a later one runs:
    // refused, in the words a task's call is, and never handed to the later
    // one's handler; what it prints to Python's own streams is not the later
    // one's output, and the later one's result counts its lines as dropped.
    #[test]
    fn a_thread_an_ended_execution_left_is_refused_and_what_it_prints_is_dropped_and_counted() {
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut first = recorder();
            let started = run(
                &kernel,
                "e1",
                "import _thread, asyncio, subprocess, sys, threading\n\
                 from oath import ProcessHandle\n\
                 seen = []\n\
                 go, finished, raw_done = threading.Event(), threading.Event(), threading.Event()\n\
                 def late():\n    \
                     go.wait(10)\n    \
                     try:\n        \
                         asyncio.run(ProcessHandle('from_the_thread').status())\n        \
                         seen.append('done')\n    \
                     except Exception as e:\n        \
                         seen.append(str(e))\n    \
                     print('from the thread')\n    \
                     print('and again')\n    \
                     sys.stdout.write('and no newline')\n    \
                     finished.set()\n\
                 def raw():\n    \
                     go.wait(10)\n    \
                     try:\n        \
                         asyncio.run(ProcessHandle('from_a_raw_thread').status())\n    \
                     except Exception:\n        \
                         pass\n    \
                     raw_done.set()\n\
                 threading.Thread(target=late, daemon=True).start()\n\
                 _thread.start_new_thread(raw, ())\n\
                 subprocess.Popen(['/bin/sh', '-c', 'sleep 0.2; echo between executions'])",
                &mut first,
            )
            .await;
            assert_eq!(started.status, "ok", "{started:?}");
            assert_eq!(started.late_output_dropped, None);
            // What a subprocess writes between the two, to its descriptor,
            // names no execution, and is dropped uncounted.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut second = recorder();
            let next = run(
                &kernel,
                "e2",
                "import time\ngo.set()\nfinished.wait(10)\nraw_done.wait(10)\ntime.sleep(0.2)\n\
                 print('e2 itself')",
                &mut second,
            )
            .await;
            assert_eq!(next.status, "ok", "{next:?}");
            assert_eq!(next.stdout, "e2 itself\n", "{next:?}");
            assert_eq!(next.host_calls, 0);
            assert!(next.failed_calls.is_empty(), "{next:?}");
            // Two lines ended, and the rest of a third.
            assert_eq!(next.late_output_dropped, Some(3), "{next:?}");
            assert_eq!(
                second.named,
                Vec::<String>::new(),
                "a thread of the first execution's, and one made in none, never acts as the \
                 second's"
            );
            let said = run(&kernel, "e3", "seen", &mut recorder()).await;
            assert_eq!(
                said.result.as_deref(),
                Some("['a host call is answered only while the execution that makes it runs']"),
                "{said:?}"
            );
            assert_eq!(said.late_output_dropped, None, "said once");
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    // Judgment: a work item a thread pool is given carries its submitter's
    // execution, since a pool's threads outlive the execution that made them; a
    // pool an earlier execution made serves a later one as that one, and the
    // earlier one as itself.
    #[test]
    fn a_pool_an_earlier_execution_made_serves_each_execution_as_itself() {
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let mut first = recorder();
            let made = run(
                &kernel,
                "e1",
                "import asyncio, concurrent.futures\n\
                 from oath import ProcessHandle\n\
                 pool = concurrent.futures.ThreadPoolExecutor(1)\n\
                 pool.submit(lambda: asyncio.run(ProcessHandle('in_e1').status())).result()['status']",
                &mut first,
            )
            .await;
            assert_eq!(made.result.as_deref(), Some("'RUNNING'"), "{made:?}");
            assert_eq!(first.named, ["in_e1"]);
            let mut second = recorder();
            let later = run(
                &kernel,
                "e2",
                "pool.submit(lambda: asyncio.run(ProcessHandle('in_e2').status())).result()['status']",
                &mut second,
            )
            .await;
            assert_eq!(later.result.as_deref(), Some("'RUNNING'"), "{later:?}");
            assert_eq!(second.named, ["in_e2"]);
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    // What an ended execution's thread prints while the host saves or restores
    // the namespace, between executions, is dropped there too, and counted in
    // the next execution's result.
    #[test]
    fn a_threads_output_read_while_a_namespace_is_saved_or_restored_is_counted_next() {
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            run(
                &kernel,
                "e1",
                "import os, threading, time\n\
                 def late():\n    \
                     for name in ('go1', 'go2'):\n        \
                         while not os.path.exists('/workspace/' + name):\n            \
                             time.sleep(0.02)\n        \
                         print('printed before', name)\n\
                 threading.Thread(target=late, daemon=True).start()",
                &mut recorder(),
            )
            .await;
            std::fs::write(lab.workspace.join("go1"), "").unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            let saved = kernel.snapshot(1024 * 1024).await.unwrap();
            std::fs::write(lab.workspace.join("go2"), "").unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            kernel.restore(&saved.document, Vec::new()).await.unwrap();
            let next = run(&kernel, "e2", "1", &mut recorder()).await;
            assert_eq!(next.late_output_dropped, Some(2), "{next:?}");
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }

    /// Refuses every `fs.patch`, its error two lines; answers every other
    /// call.
    struct RefusesWrites;

    #[async_trait::async_trait]
    impl HostCallHandler for RefusesWrites {
        async fn call(
            &mut self,
            service: &str,
            method: &str,
            _arguments: serde_json::Value,
            _stop: tokio::sync::watch::Receiver<bool>,
        ) -> Result<serde_json::Value, HostCallError> {
            if (service, method) == ("fs", "patch") {
                return Err(HostCallError {
                    kind: "denied".into(),
                    message: "no filesystem.write over src/lib.rs\nthe rest of it".into(),
                });
            }
            if (service, method) == ("fs", "read") {
                return Err(HostCallError {
                    kind: "failed".into(),
                    message: "x".repeat(300),
                });
            }
            Ok(serde_json::json!({ "status": "RUNNING" }))
        }
    }

    // An execution's result names the host calls that failed, each its method
    // and its error's first line, the first eight in the order they failed and
    // a count of the rest, so a refusal the code caught and went on past is not
    // read as success.
    #[test]
    fn the_calls_that_failed_are_named_the_first_eight_and_the_rest_counted() {
        assert_eq!(oath_execution::python::kernel::MAX_FAILED_CALLS_NAMED, 8);
        let runtime = runtime();
        let lab = Lab::new();
        rt().block_on(async {
            let kernel = lab.kernel(&runtime).await;
            let ran = run(
                &kernel,
                "e1",
                "from oath import fs, ProcessHandle\n\
                 try:\n    \
                     await fs.read('x')\n\
                 except Exception:\n    \
                     pass\n\
                 for i in range(10):\n    \
                     try:\n        \
                         await fs.patch('src/lib.rs', [])\n    \
                     except Exception:\n        \
                         pass\n\
                 await ProcessHandle('p').status()\n\
                 'went on'",
                &mut RefusesWrites,
            )
            .await;
            assert_eq!(ran.status, "ok", "{ran:?}");
            assert_eq!(ran.result.as_deref(), Some("'went on'"));
            assert_eq!(ran.host_calls, 12);
            assert_eq!(ran.failed_calls.len(), 8, "{ran:?}");
            // A long first line is cut, marked, to the bound.
            assert_eq!(ran.failed_calls[0].method, "fs.read");
            assert_eq!(
                ran.failed_calls[0].error,
                format!(
                    "{}…",
                    "x".repeat(oath_execution::python::kernel::FAILED_CALL_ERROR_CHARS)
                )
            );
            for call in &ran.failed_calls[1..] {
                assert_eq!(call.method, "fs.patch");
                assert_eq!(call.error, "no filesystem.write over src/lib.rs");
            }
            assert_eq!(ran.failed_calls_unnamed, 3);
            let clean = run(&kernel, "e2", "1", &mut RefusesWrites).await;
            assert!(clean.failed_calls.is_empty() && clean.failed_calls_unnamed == 0);
            kernel.shutdown(Duration::from_secs(5)).await;
        });
    }
}

mod skill_runner {
    //! The host's end of a skill's runner, in a real sandbox.

    use super::*;
    use oath_execution::python::kernel::HostCallHandler;
    use oath_execution::python::protocol::HostCallError;
    use oath_execution::python::skill::{FailureKind, Invocation, Invoked, invoke};
    use oath_execution::python::skill_env::SANDBOX_SKILL_PACKAGE;

    /// The skill's code: one module, several exports.
    const MODULE: &str = r#"
import importlib.util, socket
import oath

def echo(text):
    print("noise on standard output")
    return {"said": text}

async def reads(path):
    found = await oath.fs.read(path=path)
    return {"read": found["text"]}

async def denied(path):
    return await oath.fs.read(path=path)

def raises():
    raise ValueError("the skill's own failure")

def unjson():
    return {1, 2}

def sleeps():
    import time
    time.sleep(30)

def threaded(path):
    import asyncio, threading
    found = {}
    def read():
        try:
            found["read"] = asyncio.run(oath.fs.read(path=path))["text"]
        except Exception as error:
            found["refused"] = str(error)
    thread = threading.Thread(target=read)
    thread.start()
    thread.join()
    return found

def isolated():
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=1).close()
        network = True
    except OSError:
        network = False
    return {
        "network": network,
        "ipython": importlib.util.find_spec("IPython") is not None,
    }
"#;

    /// Answers `fs.read` with fixed text, and refuses `fs.read` of `secret`.
    struct Files {
        calls: Vec<String>,
    }

    #[async_trait::async_trait]
    impl HostCallHandler for Files {
        async fn call(
            &mut self,
            service: &str,
            method: &str,
            arguments: serde_json::Value,
            _stop: tokio::sync::watch::Receiver<bool>,
        ) -> Result<serde_json::Value, HostCallError> {
            self.calls.push(format!("{service}.{method}"));
            if arguments["path"] == "secret" {
                return Err(HostCallError {
                    kind: "denied".into(),
                    message: "not within the invocation's grants".into(),
                });
            }
            Ok(serde_json::json!({"text": "hello from the host"}))
        }
    }

    /// A package holding `MODULE` as `audit`, and `broken`, which imports
    /// what its environment does not have.
    fn package() -> crate::common::Scratch {
        let dir = crate::common::tempdir().unwrap();
        std::fs::write(dir.path().join("audit.py"), MODULE).unwrap();
        std::fs::write(
            dir.path().join("broken.py"),
            "import a_package_nobody_installed\n",
        )
        .unwrap();
        dir
    }

    fn environment(runtime: &Runtime) -> PathBuf {
        let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
        let digest: oath_core::artifact::ContentDigest =
            "blake3:7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e"
                .parse()
                .unwrap();
        SkillEnvironments::new(&data)
            .install(runtime, &digest, b"# the standard library only\n")
            .unwrap()
            .dir
    }

    impl Lab {
        fn invoke(
            &self,
            runtime: &Runtime,
            package: &Path,
            module: &str,
            function: &str,
            arguments: serde_json::Value,
            timeout: Duration,
        ) -> (Invoked, Vec<String>) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let environment = environment(runtime);
            rt.block_on(async {
                let channelled = self
                    .supervisor
                    .start_channelled(Launch {
                        elevated: oath_execution::supervisor::Elevated::none(),
                        context: &self.context,
                        access: WorkspaceAccess::Hidden,
                        workspace_root: &self.workspace,
                        cwd: oath_execution::sandbox::HOME_TARGET.into(),
                        command: CommandLine {
                            program: Environment::sandbox_interpreter(),
                            args: Runtime::skill_runner_arguments(),
                        },
                        timeout: Duration::MAX,
                        cancel: None,
                        python_runtime: Some(runtime.dir.clone()),
                        extensions: vec![
                            ExtensionMount::package(SANDBOX_SKILL_PACKAGE, package),
                            ExtensionMount::environment(SANDBOX_SKILL_ENVIRONMENT, &environment),
                        ],
                        dispatch: None,
                        protection: Default::default(),
                    })
                    .await
                    .unwrap();
                let mut files = Files { calls: Vec::new() };
                let invoked = invoke(
                    channelled,
                    Invocation {
                        invocation_id: "operation_1".into(),
                        module: module.into(),
                        function: function.into(),
                        arguments,
                    },
                    timeout,
                    None,
                    &mut files,
                )
                .await
                .unwrap();
                (invoked, files.calls)
            })
        }
    }

    use std::path::Path;

    #[test]
    fn an_export_returns_its_value_and_reaches_the_host_through_its_handler() {
        // One invocation, its host calls answered by the caller's handler, and
        // what it prints kept off the channel.
        let runtime = runtime();
        let lab = Lab::new();
        let package = package();
        let long = Duration::from_secs(60);
        let (echoed, calls) = lab.invoke(
            &runtime,
            package.path(),
            "audit",
            "echo",
            serde_json::json!({"text": "hi"}),
            long,
        );
        assert_eq!(echoed.outcome, Ok(serde_json::json!({"said": "hi"})));
        assert!(calls.is_empty());
        let (read, calls) = lab.invoke(
            &runtime,
            package.path(),
            "audit",
            "reads",
            serde_json::json!({"path": "notes.txt"}),
            long,
        );
        assert_eq!(
            read.outcome,
            Ok(serde_json::json!({"read": "hello from the host"}))
        );
        assert_eq!((read.host_calls, calls), (1, vec!["fs.read".to_owned()]));
        // A thread the export starts carries its invocation, and its host call
        // is the invocation's.
        let (threaded, calls) = lab.invoke(
            &runtime,
            package.path(),
            "audit",
            "threaded",
            serde_json::json!({"path": "notes.txt"}),
            long,
        );
        assert_eq!(
            threaded.outcome,
            Ok(serde_json::json!({"read": "hello from the host"}))
        );
        assert_eq!(calls, vec!["fs.read".to_owned()]);
        drop(lab.world);
    }

    #[test]
    fn a_failure_is_typed_and_its_traceback_kept_apart() {
        // Dependency, runtime and invalid output are the runner's to say; a
        // refused host call raises in the skill as a denial.
        let runtime = runtime();
        let lab = Lab::new();
        let package = package();
        let long = Duration::from_secs(60);
        let failed = |module: &str, function: &str, arguments| {
            lab.invoke(&runtime, package.path(), module, function, arguments, long)
                .0
                .outcome
                .unwrap_err()
        };
        let dependency = failed("broken", "anything", serde_json::json!({}));
        assert_eq!(dependency.kind, FailureKind::Dependency);
        assert_eq!(dependency.name, "ModuleNotFoundError");
        let raised = failed("audit", "raises", serde_json::json!({}));
        assert_eq!(raised.kind, FailureKind::Runtime);
        assert_eq!(raised.message, "the skill's own failure");
        assert!(raised.traceback.contains("raises"), "{}", raised.traceback);
        let unjson = failed("audit", "unjson", serde_json::json!({}));
        assert_eq!(unjson.kind, FailureKind::InvalidOutput);
        let denied = failed("audit", "denied", serde_json::json!({"path": "secret"}));
        assert_eq!(
            (denied.kind, denied.name.as_str()),
            (FailureKind::Runtime, "CapabilityDenied")
        );
        drop(lab.world);
    }

    #[test]
    fn an_invocation_past_its_time_is_ended_with_its_sandbox() {
        let runtime = runtime();
        let lab = Lab::new();
        let package = package();
        let began = std::time::Instant::now();
        let (invoked, _) = lab.invoke(
            &runtime,
            package.path(),
            "audit",
            "sleeps",
            serde_json::json!({}),
            Duration::from_secs(2),
        );
        assert_eq!(invoked.outcome.unwrap_err().kind, FailureKind::Timeout);
        assert!(began.elapsed() < Duration::from_secs(20));
        drop(lab.world);
    }

    #[test]
    fn a_skill_runs_with_no_network_and_none_of_the_kernels_packages() {
        // No network, and the kernel's dependencies are not the skill's.
        let runtime = runtime();
        let lab = Lab::new();
        let package = package();
        let (invoked, _) = lab.invoke(
            &runtime,
            package.path(),
            "audit",
            "isolated",
            serde_json::json!({}),
            Duration::from_secs(60),
        );
        assert_eq!(
            invoked.outcome,
            Ok(serde_json::json!({"network": false, "ipython": false}))
        );
        drop(lab.world);
    }
}
