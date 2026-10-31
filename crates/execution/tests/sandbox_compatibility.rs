//! What a sandbox still lets a project do, under its syscall filter and in
//! its cgroup ("Compatibility testing is mandatory", Tests).
//!
//! A small Rust project and a small Python project, each under
//! `tests/fixtures/compat/`, are copied into a workspace and built and
//! tested inside a real sandbox, launched through the supervisor as an
//! `exec` is, with write access to the workspace and nothing else. Neither
//! has a dependency, so nothing is fetched and the sandbox keeps no network.
//! Each exercises what such projects ordinarily do: threads, a child
//! process, a process pool, an event loop, files.
//!
//! **Where the Rust toolchain comes from (provisional).** The design says "from
//! what `/usr` provides", but neither this project's own hosts nor CI's runner
//! has a toolchain in `/usr`: rustup keeps it under the user's home, which no
//! sandbox shows, and `/usr/bin/rustc` is at most rustup's proxy, which cannot
//! find it there. So the test asks the host's own `rustc` for its sysroot, the
//! toolchain the workspace itself is built with, and, when that is not under
//! `/usr`, binds it read-only into the sandbox through the one existing mount
//! that binds a host directory read-only at a path of the test's choosing, an
//! extension package's. The sandbox gains a read-only directory and nothing
//! else: no environment from the host, no network, no other path. A sysroot
//! under `/usr` is already shown, and is used where it is.
//!
//! **These need bubblewrap, a delegated cgroup, `/usr/bin/python3`, a C
//! linker in `/usr` and the host's Rust toolchain, and fail rather than skip
//! without them**, as every sandbox suite does; the toolchain is there
//! wherever this suite can be built.

use crate::common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::World;
use oath_core::process::{CommandLine, ProcessStatus};
use oath_execution::sandbox::{ExtensionMount, SandboxBackend, WorkspaceAccess};
use oath_execution::supervisor::{Launch, Supervised};
use oath_execution::{BubblewrapBackend, CapabilityContext, ProcessSupervisor};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};

/// Where the host's toolchain appears inside the sandbox, when it is not
/// under `/usr`.
const TOOLCHAIN_TARGET: &str = "/opt/oath/toolchain";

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
            "this host cannot build the sandbox these tests exercise ({:?}: {}); they \
             fail rather than skip",
            refusal.reason, refusal.detail
        );
    }
    backend
}

/// Copy the directory `from` into `to`, files and directories alone.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

struct Lab {
    world: World,
    workspace: PathBuf,
    artifacts: Arc<dyn ArtifactStore>,
}

impl Lab {
    /// A workspace holding the fixture project `name`.
    fn with(name: &str) -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/compat")
                .join(name),
            &workspace,
        );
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

    /// Run `script` with write access to the workspace, `extensions` laid
    /// over the sandbox read-only, to its end.
    fn run(&self, script: &str, extensions: Vec<ExtensionMount>) -> (Supervised, String) {
        let context = CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: None,
        };
        let supervisor = ProcessSupervisor::new(
            Arc::new(bubblewrap()) as Arc<dyn SandboxBackend>,
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::clone(&self.artifacts),
        );
        let ran = runtime()
            .block_on(supervisor.run(Launch {
                elevated: oath_execution::supervisor::Elevated::none(),
                context: &context,
                access: WorkspaceAccess::ReadWrite,
                workspace_root: &self.workspace,
                cwd: "/workspace".to_owned(),
                command: CommandLine {
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), script.to_owned()],
                },
                timeout: Duration::from_secs(600),
                cancel: None,
                python_runtime: None,
                extensions,
                dispatch: None,
                protection: Default::default(),
            }))
            .expect("the process ran");
        let said = format!(
            "{}\n{}",
            String::from_utf8_lossy(&ran.kept.0),
            String::from_utf8_lossy(&ran.kept.1)
        );
        (ran, said)
    }
}

/// The toolchain the host's own `rustc` resolves to: its sysroot, and where
/// the sandbox sees it.
fn host_toolchain() -> (PathBuf, String) {
    let output = std::process::Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect(
            "the host's rustc, which built this suite, answers; these tests fail rather \
             than skip without it",
        );
    assert!(output.status.success(), "{output:?}");
    let sysroot = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    let sysroot = std::fs::canonicalize(&sysroot).unwrap();
    assert!(
        sysroot.join("bin/cargo").is_file() && sysroot.join("bin/rustc").is_file(),
        "{} holds no cargo and rustc",
        sysroot.display()
    );
    let inside = if sysroot.starts_with("/usr") {
        sysroot.display().to_string()
    } else {
        TOOLCHAIN_TARGET.to_owned()
    };
    (sysroot, inside)
}

#[test]
fn a_small_rust_project_builds_and_its_tests_pass_inside_a_sandbox() {
    // A build and a test run under the filter, in a bounded cgroup, with no
    // network and nothing fetched.
    let lab = Lab::with("rust");
    let (sysroot, inside) = host_toolchain();
    let extensions = if inside == TOOLCHAIN_TARGET {
        vec![ExtensionMount::package(TOOLCHAIN_TARGET, &sysroot)]
    } else {
        Vec::new()
    };
    let (ran, said) = lab.run(
        &format!(
            "set -e; grep -E '^Seccomp' /proc/self/status; \
             export RUSTC={inside}/bin/rustc RUSTDOC={inside}/bin/rustdoc CARGO_HOME=/tmp/cargo-home; \
             {inside}/bin/cargo build --offline --quiet; \
             {inside}/bin/cargo test --offline --quiet 2>&1; \
             ./target/debug/oath-compat-fixture"
        ),
        extensions,
    );
    assert_eq!(
        (ran.status, ran.exit_code),
        (ProcessStatus::Exited, Some(0)),
        "{said}"
    );
    assert!(said.contains("Seccomp:\t2"), "under the filter: {said}");
    assert!(said.contains("Seccomp_filters:\t1"), "{said}");
    // The library's tests, the binary's (none), the integration test's and
    // the doctest's, each run and each passing.
    assert_eq!(said.matches("test result: ok").count(), 4, "{said}");
    assert_eq!(
        said.matches("test result: ok. 3 passed").count(),
        1,
        "{said}"
    );
    assert_eq!(
        said.matches("test result: ok. 1 passed").count(),
        2,
        "{said}"
    );
    assert!(said.lines().any(|l| l == "3"), "the binary ran: {said}");
    assert!(
        lab.workspace
            .join("target/debug/oath-compat-fixture")
            .is_file()
    );
}

#[test]
fn a_small_python_project_builds_and_its_tests_pass_inside_a_sandbox() {
    // The system's Python compiles the project and runs its standard library
    // `unittest` suite under the filter: threads, a child process, a pool of
    // forked processes, an event loop and files.
    let lab = Lab::with("python");
    let (ran, said) = lab.run(
        "set -e; grep -E '^Seccomp' /proc/self/status; \
         /usr/bin/python3 -m compileall -q src; \
         PYTHONPATH=src /usr/bin/python3 -m unittest discover -s tests -v 2>&1",
        Vec::new(),
    );
    assert_eq!(
        (ran.status, ran.exit_code),
        (ProcessStatus::Exited, Some(0)),
        "{said}"
    );
    assert!(said.contains("Seccomp:\t2"), "under the filter: {said}");
    assert!(said.contains("Seccomp_filters:\t1"), "{said}");
    assert!(said.contains("Ran 6 tests"), "{said}");
    assert!(said.contains("\nOK"), "{said}");
    assert!(
        std::fs::read_dir(lab.workspace.join("src/compat/__pycache__"))
            .unwrap()
            .next()
            .is_some(),
        "compiled"
    );
}
