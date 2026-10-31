//! Packages a person adds for a folder's kernels, made by `uv` from a
//! directory of wheels and seen read-only in a real sandbox.
//!
//! Every environment here is resolved and installed from wheels the test
//! writes, `--no-index`, so no test reaches the network; the runtime itself
//! is the shared one the other Python tests provision.

use crate::common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::World;
use oath_core::kernel_environment::Requirement;
use oath_core::process::{CommandLine, ProcessStatus};
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::python::kernel_env::{
    KernelEnvironments, OnHost, PackageSource, SANDBOX_KERNEL_ENVIRONMENT,
};
use oath_execution::python::provision::{ManagedPython, ProvisionError, Runtime};
use oath_execution::sandbox::ExtensionMount;
use oath_execution::supervisor::Launch;
use oath_execution::{
    BubblewrapBackend, CapabilityContext, ProcessSupervisor, ResultPayload, WorkspaceAccess,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};

#[path = "fixtures/wheels.rs"]
mod wheels;
use wheels::Wheel;

fn runtime() -> Runtime {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    ManagedPython::new(&data)
        .install()
        .expect("the managed Python runtime provisions (needs uv, and the network once)")
}

fn requirements(texts: &[&str]) -> Vec<Requirement> {
    texts
        .iter()
        .map(|t| Requirement::parse(t).unwrap())
        .collect()
}

/// A data directory of its own whose runtime is the shared one, and a
/// directory of wheels.
struct Folder {
    dir: tempfile::TempDir,
}

impl Folder {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        let shared = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python/python");
        std::os::unix::fs::symlink(shared, dir.path().join("data/python")).unwrap();
        Self { dir }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn wheels(&self) -> PathBuf {
        self.dir.path().join("wheels")
    }

    fn environments(&self) -> KernelEnvironments {
        KernelEnvironments::new(&self.data())
    }

    fn source(&self) -> PackageSource {
        PackageSource::Wheels(self.wheels())
    }
}

// An environment is compiled into a hash-locked list against the runtime's
// interpreter and installed from wheels alone, here a directory of them with no
// index asked, into a directory named by the digest of the runtime and the
// list; made again, it is found.
#[test]
fn a_folders_environment_is_hash_locked_made_from_wheels_alone_and_named_by_its_digest() {
    let runtime = runtime();
    let folder = Folder::new();
    Wheel {
        name: "alpha",
        version: "1.0",
        requires: &["beta>=2"],
        files: &[("alpha/__init__.py", "WHERE = 'environment'\n")],
    }
    .write(&folder.wheels());
    Wheel::module("beta", "2.1", &[("beta/__init__.py", "")]).write(&folder.wheels());
    let made = folder
        .environments()
        .make(&runtime, &requirements(&["alpha"]), &folder.source())
        .unwrap();
    assert!(made.newly);
    assert!(made.lock.contains("alpha==1.0"), "{}", made.lock);
    assert!(
        made.lock.contains("beta==2.1"),
        "a dependency is locked too"
    );
    assert_eq!(
        made.lock.matches("--hash=sha256:").count(),
        2,
        "every package is pinned by its hash: {}",
        made.lock
    );
    assert_eq!(
        made.environment.digest,
        KernelEnvironments::digest_of(made.lock.as_bytes())
    );
    assert_eq!(
        made.environment.dir,
        folder.environments().dir_of(&made.environment.digest)
    );
    assert!(
        made.environment
            .dir
            .join("site/alpha/__init__.py")
            .is_file()
    );
    assert!(made.environment.dir.join("site/beta/__init__.py").is_file());
    assert_eq!(
        folder
            .environments()
            .on_host(&made.environment.digest, made.lock.as_bytes()),
        OnHost::Made(made.environment.clone())
    );
    let again = folder
        .environments()
        .make(&runtime, &requirements(&["alpha"]), &folder.source())
        .unwrap();
    assert!(!again.newly, "found, never made twice");
    assert_eq!(again.environment, made.environment);
    // Nothing half-made is left beside it.
    let leftovers: Vec<_> = std::fs::read_dir(folder.data().join("kernel-environments"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".staging-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

// Wheels only, so nothing is built from source at install; a package with no
// wheel is refused, saying what `uv` said, and nothing is left in place.
#[test]
fn a_package_with_no_wheel_is_refused_and_nothing_half_made_is_left() {
    let runtime = runtime();
    let folder = Folder::new();
    wheels::sdist(&folder.wheels(), "sourceonly", "1.0");
    let refused = folder
        .environments()
        .make(&runtime, &requirements(&["sourceonly"]), &folder.source())
        .unwrap_err();
    assert!(
        matches!(refused, ProvisionError::Failed { .. }),
        "{refused}"
    );
    let root = folder.data().join("kernel-environments");
    let left: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name != ".home")
        .collect();
    assert!(left.is_empty(), "nothing half made: {left:?}");
}

// Wheels only in the resolution too, so a newer release that is a source
// archive alone is passed over for the wheel, never built.
#[test]
fn a_wheel_is_chosen_over_a_newer_source_archive_which_is_never_built() {
    let runtime = runtime();
    let folder = Folder::new();
    Wheel::module("mixed", "1.0", &[("mixed/__init__.py", "")]).write(&folder.wheels());
    wheels::sdist(&folder.wheels(), "mixed", "2.0");
    let made = folder
        .environments()
        .make(&runtime, &requirements(&["mixed"]), &folder.source())
        .unwrap();
    assert!(made.lock.contains("mixed==1.0"), "{}", made.lock);
}

// Resolved beside the runtime's own packages, which the kernel imports first: a
// requirement on one of them is held to the runtime's version and left out of
// the environment, and one the runtime's version cannot meet is refused rather
// than installed where it would be shadowed.
#[test]
fn the_runtimes_own_packages_constrain_the_list_and_are_left_out_of_it() {
    let runtime = runtime();
    let folder = Folder::new();
    let pinned = oath_execution::python::sources::REQUIREMENTS_LOCK
        .lines()
        .find_map(|line| line.trim().strip_prefix("pygments=="))
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the runtime locks pygments");
    // A stand-in for the runtime's pygments, at its version, so the
    // resolver can read its metadata without an index.
    Wheel::module("pygments", pinned, &[("pygments/__init__.py", "")]).write(&folder.wheels());
    Wheel {
        name: "gamma",
        version: "1.0",
        requires: &["pygments>=2"],
        files: &[("gamma/__init__.py", "")],
    }
    .write(&folder.wheels());
    Wheel {
        name: "delta",
        version: "1.0",
        requires: &["pygments<2"],
        files: &[("delta/__init__.py", "")],
    }
    .write(&folder.wheels());
    let made = folder
        .environments()
        .make(&runtime, &requirements(&["gamma"]), &folder.source())
        .unwrap();
    assert!(made.lock.contains("gamma==1.0"), "{}", made.lock);
    assert!(!made.lock.contains("pygments"), "left out: {}", made.lock);
    assert!(!made.environment.dir.join("site/pygments").exists());
    let refused = folder
        .environments()
        .make(&runtime, &requirements(&["delta"]), &folder.source())
        .unwrap_err();
    assert!(refused.to_string().contains("pygments"), "{refused}");
}

/// A sandbox with the runtime and an environment mounted, as a kernel's is.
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

    fn python(&self, runtime: &Runtime, environment: &Path, code: &str) -> (Option<i32>, String) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let supervised = rt
            .block_on(self.supervisor.run(Launch {
                elevated: oath_execution::supervisor::Elevated::none(),
                context: &self.context,
                access: WorkspaceAccess::ReadWrite,
                workspace_root: &self.workspace,
                cwd: "/workspace".into(),
                command: CommandLine {
                    program: runtime.sandbox_interpreter(),
                    args: vec!["-I".into(), "-B".into(), "-c".into(), code.to_owned()],
                },
                timeout: Duration::from_secs(60),
                cancel: None,
                python_runtime: Some(runtime.dir.clone()),
                extensions: vec![ExtensionMount::kernel_environment(
                    SANDBOX_KERNEL_ENVIRONMENT,
                    environment,
                )],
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

// The environment is mounted read-only, wherever its source lies on the host,
// and its spec names no host path: code in the sandbox can neither change a
// package nor add one, and the host's copy is unchanged.
#[test]
fn the_environment_is_read_only_inside_the_sandbox_and_unchanged_on_the_host() {
    let runtime = runtime();
    let folder = Folder::new();
    Wheel::module("epsilon", "1.0", &[("epsilon/__init__.py", "VALUE = 1\n")])
        .write(&folder.wheels());
    let made = folder
        .environments()
        .make(&runtime, &requirements(&["epsilon"]), &folder.source())
        .unwrap();
    let lab = Lab::new();
    let code = format!(
        "import os\n\
         said = []\n\
         for act in (lambda: open('{SANDBOX_KERNEL_ENVIRONMENT}/site/epsilon/__init__.py', 'w').write('VALUE = 2'),\n\
                     lambda: open('{SANDBOX_KERNEL_ENVIRONMENT}/site/planted.py', 'w').write('x'),\n\
                     lambda: os.remove('{SANDBOX_KERNEL_ENVIRONMENT}/requirements.lock'),\n\
                     lambda: os.rename('{SANDBOX_KERNEL_ENVIRONMENT}/site/epsilon', '{SANDBOX_KERNEL_ENVIRONMENT}/site/moved')):\n\
         \x20   try:\n\
         \x20       act(); said.append('changed')\n\
         \x20   except OSError as e:\n\
         \x20       said.append(e.__class__.__name__ + ':' + str(e.errno))\n\
         print(' '.join(said))\n\
         print(os.path.exists('{}'))\n",
        made.environment.dir.display()
    );
    let (exit, stdout) = lab.python(&runtime, &made.environment.dir, &code);
    assert_eq!(exit, Some(0), "{stdout}");
    let mut lines = stdout.lines();
    let refused = lines.next().unwrap();
    assert!(
        refused
            .split(' ')
            .all(|said| said.starts_with("OSError:30")),
        "every write is refused, read-only (EROFS): {refused}"
    );
    assert_eq!(
        lines.next(),
        Some("False"),
        "no host path reaches the sandbox"
    );
    assert_eq!(
        std::fs::read_to_string(made.environment.dir.join("site/epsilon/__init__.py")).unwrap(),
        "VALUE = 1\n"
    );
    assert!(!made.environment.dir.join("site/planted.py").exists());
    assert!(matches!(
        folder
            .environments()
            .on_host(&made.environment.digest, made.lock.as_bytes()),
        OnHost::Made(_)
    ));
    drop(lab.world);
}
