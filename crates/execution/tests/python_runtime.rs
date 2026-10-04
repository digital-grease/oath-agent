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
