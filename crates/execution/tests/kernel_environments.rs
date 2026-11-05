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
///
/// On the filesystem the shared runtime and `uv`'s cache are on, as a
/// host's data directory holds its environments and its cache together:
/// on two filesystems `uv` could only copy, whatever it was asked, and a
/// test could not see what it does on one.
struct Folder {
    dir: crate::common::Scratch,
}

impl Folder {
    fn new() -> Self {
        let dir = crate::common::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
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

// A dependency on a package the runtime locks only for another platform, as it
// locks `colorama` for Windows, is resolved into the folder's environment and
// installed there, since the runtime does not hold it here; leaving it out as
// one of the runtime's would leave it nowhere.
#[test]
fn a_dependency_the_runtime_locks_but_does_not_install_here_is_put_in_the_environment() {
    let runtime = runtime();
    assert!(
        oath_execution::python::sources::REQUIREMENTS_LOCK
            .contains("colorama==0.4.6 ; sys_platform == 'win32'"),
        "the runtime locks colorama for Windows alone"
    );
    let installed: Vec<String> = std::fs::read_dir(runtime.dir.join("site"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_lowercase())
        .collect();
    assert!(
        !installed.iter().any(|name| name.starts_with("colorama")),
        "this host's runtime holds no colorama: {installed:?}"
    );
    let folder = Folder::new();
    Wheel::module("colorama", "0.4.6", &[("colorama/__init__.py", "")]).write(&folder.wheels());
    Wheel {
        name: "spinner",
        version: "1.0",
        requires: &["colorama>=0.3"],
        files: &[("spinner/__init__.py", "import colorama\n")],
    }
    .write(&folder.wheels());
    let made = folder
        .environments()
        .make(&runtime, &requirements(&["spinner"]), &folder.source())
        .unwrap();
    assert!(made.lock.contains("spinner==1.0"), "{}", made.lock);
    assert!(made.lock.contains("colorama==0.4.6"), "{}", made.lock);
    assert!(
        made.environment
            .dir
            .join("site/colorama/__init__.py")
            .is_file()
    );
    // Named alone, it is the folder's too.
    let alone = folder
        .environments()
        .make(&runtime, &requirements(&["colorama"]), &folder.source())
        .unwrap();
    assert!(alone.lock.contains("colorama==0.4.6"), "{}", alone.lock);
}

// An environment whose directory holds another list than its digest names is
// made again by the person's next add, whole: the new directory is exchanged
// for the altered one, which is set aside under a `.retired-` name, never
// removed by the command, and a host's start removes it.
#[test]
fn an_altered_environment_is_made_again_whole_and_the_old_one_set_aside() {
    let runtime = runtime();
    let folder = Folder::new();
    Wheel::module("zeta", "1.0", &[("zeta/__init__.py", "VALUE = 1\n")]).write(&folder.wheels());
    let environments = folder.environments();
    let made = environments
        .make(&runtime, &requirements(&["zeta"]), &folder.source())
        .unwrap();
    let dir = made.environment.dir.clone();
    std::fs::write(dir.join("requirements.lock"), "something else\n").unwrap();
    std::fs::write(dir.join("site/planted.py"), "x = 1\n").unwrap();
    assert_eq!(
        environments.on_host(&made.environment.digest, made.lock.as_bytes()),
        OnHost::Altered
    );
    assert!(environments.retired().is_empty());

    let again = environments
        .make(&runtime, &requirements(&["zeta"]), &folder.source())
        .unwrap();
    assert!(again.newly, "built again, never taken as made");
    assert_eq!(again.environment, made.environment);
    assert_eq!(
        environments.on_host(&made.environment.digest, made.lock.as_bytes()),
        OnHost::Made(made.environment.clone())
    );
    assert!(dir.join("site/zeta/__init__.py").is_file());
    assert!(!dir.join("site/planted.py").exists(), "nothing of the old");
    let retired = environments.retired();
    assert_eq!(retired.len(), 1, "set aside, not removed: {retired:?}");
    assert_eq!(
        std::fs::read_to_string(retired[0].join("requirements.lock")).unwrap(),
        "something else\n"
    );
    let leftovers: Vec<_> = std::fs::read_dir(folder.data().join("kernel-environments"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".staging-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // Made once more, it is found, and nothing more is set aside.
    let found = environments
        .make(&runtime, &requirements(&["zeta"]), &folder.source())
        .unwrap();
    assert!(!found.newly);
    assert_eq!(environments.retired().len(), 1);
    let (removed, failures) = environments.remove_retired();
    assert_eq!(removed, retired);
    assert!(failures.is_empty(), "{failures:?}");
    assert!(dir.join("COMPLETE").is_file(), "the environment stays");
}

// An environment's directory left without its marker, as `on_host` reads it
// missing, is made again too, where the rename onto it had failed every time.
#[test]
fn an_environment_left_without_its_marker_is_made_again() {
    let runtime = runtime();
    let folder = Folder::new();
    Wheel::module("eta", "1.0", &[("eta/__init__.py", "")]).write(&folder.wheels());
    let environments = folder.environments();
    let made = environments
        .make(&runtime, &requirements(&["eta"]), &folder.source())
        .unwrap();
    std::fs::remove_file(made.environment.dir.join("COMPLETE")).unwrap();
    assert_eq!(
        environments.on_host(&made.environment.digest, made.lock.as_bytes()),
        OnHost::Missing
    );
    let again = environments
        .make(&runtime, &requirements(&["eta"]), &folder.source())
        .unwrap();
    assert!(again.newly);
    assert_eq!(
        environments.on_host(&made.environment.digest, made.lock.as_bytes()),
        OnHost::Made(made.environment.clone())
    );
    assert_eq!(environments.retired().len(), 1);
}

/// Every regular file under `dir` that has another name, which a file `uv`
/// linked to its cache has: the cache's.
fn files_with_another_name(dir: &Path) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() && metadata.nlink() > 1 {
                found.push(path);
            }
        }
    }
    found
}

// And the module's "Made again whole" (`kernel_env`): an environment holds
// files of its own, copied out of `uv`'s cache, never linked to it. Where the
// filesystem cannot reflink, ext4 and tmpfs among them, `uv`'s default falls
// back to a hard link, and every file installed would be the cache's.
#[test]
fn an_environment_shares_no_file_with_uvs_cache() {
    let runtime = runtime();
    let folder = Folder::new();
    Wheel::module(
        "iota",
        "1.0",
        &[
            ("iota/__init__.py", "VALUE = 'the wheel'\n"),
            ("iota/data.txt", "data\n"),
        ],
    )
    .write(&folder.wheels());
    let made = folder
        .environments()
        .make(&runtime, &requirements(&["iota"]), &folder.source())
        .unwrap();
    assert!(made.environment.dir.join("site/iota/data.txt").is_file());
    let shared = files_with_another_name(&made.environment.dir);
    assert!(shared.is_empty(), "linked to the cache: {shared:?}");
}

// A skill's environment, made by the same `uv` from the same cache, holds files
// of its own too.
#[test]
fn a_skills_environment_shares_no_file_with_uvs_cache() {
    let runtime = runtime();
    let folder = Folder::new();
    let wheel = Wheel::module("kappa", "1.0", &[("kappa/__init__.py", "VALUE = 1\n")])
        .write(&folder.wheels());
    let hash: String = ring::digest::digest(&ring::digest::SHA256, &std::fs::read(&wheel).unwrap())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    // From the folder's wheels alone, so no index is asked.
    let lock = format!(
        "--no-index\n--find-links {}\nkappa==1.0 --hash=sha256:{hash}\n",
        folder.wheels().display()
    );
    let digest: oath_core::artifact::ContentDigest =
        "blake3:6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b"
            .parse()
            .unwrap();
    let made = oath_execution::python::skill_env::SkillEnvironments::new(&folder.data())
        .install(&runtime, &digest, lock.as_bytes())
        .unwrap();
    let mut packages = std::fs::read_dir(made.dir.join("lib"))
        .unwrap()
        .flatten()
        .map(|python| python.path().join("site-packages/kappa/__init__.py"));
    assert!(
        packages.any(|module| module.is_file()),
        "kappa is installed"
    );
    let shared = files_with_another_name(&made.dir);
    assert!(shared.is_empty(), "linked to the cache: {shared:?}");
}

// The runtime the environments are made against holds its packages as files of
// its own too, so nothing altered in the cache reaches a kernel's next start
// and nothing altered in it reaches the cache.
#[test]
fn the_runtimes_packages_share_no_file_with_uvs_cache() {
    let runtime = runtime();
    let shared = files_with_another_name(&runtime.dir.join("site"));
    assert!(shared.is_empty(), "linked to the cache: {shared:?}");
}

// The module's "Made again whole" (`kernel_env`): a file altered in place in
// one folder's environment, written through rather than replaced, alters no
// environment made after it, another folder's from the same wheels or its own
// made again once found altered: each reads the wheel's own content. Linked to
// the cache, the write would have changed the cache's file, and neither the
// lock nor `--require-hashes` would see it.
#[test]
fn altering_one_environment_in_place_alters_no_environment_made_after_it() {
    let runtime = runtime();
    let first = Folder::new();
    let second = Folder::new();
    Wheel::module(
        "lambda_pkg",
        "1.0",
        &[("lambda_pkg/__init__.py", "VALUE = 'the wheel'\n")],
    )
    .write(&first.wheels());
    // One directory of wheels for both folders, so both installs read the
    // same entry of the cache.
    let source = first.source();
    let module = |dir: &Path| dir.join("site/lambda_pkg/__init__.py");
    let made = first
        .environments()
        .make(&runtime, &requirements(&["lambda_pkg"]), &source)
        .unwrap();
    // Truncated and written through: the same file, not one renamed over it.
    std::fs::write(module(&made.environment.dir), "VALUE = 'altered'\n").unwrap();

    let other = second
        .environments()
        .make(&runtime, &requirements(&["lambda_pkg"]), &source)
        .unwrap();
    assert!(other.newly);
    assert_eq!(
        std::fs::read_to_string(module(&other.environment.dir)).unwrap(),
        "VALUE = 'the wheel'\n",
        "another folder's environment holds the wheel's own file"
    );

    std::fs::write(
        made.environment.dir.join("requirements.lock"),
        "something else\n",
    )
    .unwrap();
    let again = first
        .environments()
        .make(&runtime, &requirements(&["lambda_pkg"]), &source)
        .unwrap();
    assert!(again.newly, "found altered and made again");
    assert_eq!(
        std::fs::read_to_string(module(&again.environment.dir)).unwrap(),
        "VALUE = 'the wheel'\n",
        "made again afresh, not from what was altered"
    );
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

// A kernel that mounted its folder's environment before it was altered goes on
// reading what it mounted when the person's add makes the environment again:
// what was set aside is not removed from under it, so a module it first imports
// afterwards is still there.
#[test]
fn a_kernel_that_mounted_an_environment_keeps_reading_it_when_it_is_made_again() {
    let runtime = runtime();
    let folder = Folder::new();
    Wheel::module("theta", "1.0", &[("theta/__init__.py", "VALUE = 'made'\n")])
        .write(&folder.wheels());
    let environments = folder.environments();
    let made = environments
        .make(&runtime, &requirements(&["theta"]), &folder.source())
        .unwrap();
    let lab = Lab::new();
    let started = lab.workspace.join("started");
    let go = lab.workspace.join("go");
    let code = format!(
        "import os, sys, time\n\
         open('/workspace/started', 'w').close()\n\
         deadline = time.monotonic() + 50\n\
         while not os.path.exists('/workspace/go') and time.monotonic() < deadline:\n\
         \x20   time.sleep(0.05)\n\
         sys.path.append('{SANDBOX_KERNEL_ENVIRONMENT}/site')\n\
         import theta\n\
         print(theta.VALUE)\n"
    );
    // The person's add, on a thread of its own once the kernel runs.
    let person = {
        let environments = environments.clone();
        let runtime = runtime.clone();
        let source = folder.source();
        let dir = made.environment.dir.clone();
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(50);
            while !started.exists() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the sandbox never started"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            // Altered on the host while the kernel runs, then made again.
            std::fs::write(dir.join("site/theta/__init__.py"), "VALUE = 'mounted'\n").unwrap();
            std::fs::write(dir.join("requirements.lock"), "something else\n").unwrap();
            let again = environments.make(&runtime, &requirements(&["theta"]), &source);
            std::fs::write(&go, "").unwrap();
            again
        })
    };
    let (exit, stdout) = lab.python(&runtime, &made.environment.dir, &code);
    let again = person.join().unwrap().unwrap();
    assert!(again.newly);
    assert_eq!(exit, Some(0), "{stdout}");
    assert_eq!(
        stdout.trim(),
        "mounted",
        "the kernel reads the directory it mounted"
    );
    assert_eq!(
        std::fs::read_to_string(made.environment.dir.join("site/theta/__init__.py")).unwrap(),
        "VALUE = 'made'\n",
        "the environment in place is made afresh"
    );
    drop(lab.world);
}

/// A runtime named as this build names its own, and a skill's environment,
/// under `data`, each holding a file that is the cache's own inode, as `uv`
/// linked them before every install copied; and the cache's file.
fn linked_runtime_and_skill(data: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let python = data.join("python");
    let cached = python.join("cache/archive-v0/abc/module.py");
    std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
    std::fs::write(&cached, "VALUE = 'the wheel'\n").unwrap();
    let runtime = python.join(ManagedPython::runtime_id());
    std::fs::create_dir_all(runtime.join("site")).unwrap();
    std::fs::write(runtime.join("COMPLETE"), "").unwrap();
    std::fs::write(
        runtime.join("MANIFEST"),
        "version=3.13.15\ninterpreter=interpreters/cpython/bin/python3\n",
    )
    .unwrap();
    std::fs::hard_link(&cached, runtime.join("site/module.py")).unwrap();
    std::fs::write(runtime.join("site/own.py"), "OWN = 1\n").unwrap();
    let skill = data.join("extensions/environments").join(SKILL_ENVIRONMENT);
    std::fs::create_dir_all(skill.join("lib")).unwrap();
    std::fs::write(skill.join("COMPLETE"), "").unwrap();
    std::fs::hard_link(&cached, skill.join("lib/module.py")).unwrap();
    std::os::unix::fs::symlink("/opt/oath/python/bin/python3", skill.join("python")).unwrap();
    (runtime, skill, cached)
}

/// The name, its digest's hex, of the skill's environment
/// [`linked_runtime_and_skill`] makes.
const SKILL_ENVIRONMENT: &str = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";

// The runtime, and a skill's environment, whose files are `uv`'s cache's own
// are made again, whole, from what they hold, when the host is given them: each
// then shares no inode with the cache, holds what it held, its links among it,
// and the old one is set aside, never removed, the cache's file left as it is;
// one holding files of its own is given as it is.
#[test]
fn a_runtime_and_a_skills_environment_linked_to_the_cache_are_made_again_when_given() {
    use oath_execution::python::skill_env::SkillEnvironments;
    use std::os::unix::fs::MetadataExt as _;
    let dir = crate::common::tempdir().unwrap();
    let data = dir.path().join("data");
    let (runtime_dir, skill_dir, cached) = linked_runtime_and_skill(&data);
    let cache_inode = std::fs::metadata(&cached).unwrap().ino();

    let given = ManagedPython::new(&data).installed_own().unwrap().unwrap();
    assert_eq!(given.dir, runtime_dir);
    assert!(files_with_another_name(&runtime_dir).is_empty());
    assert_eq!(
        std::fs::read_to_string(runtime_dir.join("site/module.py")).unwrap(),
        "VALUE = 'the wheel'\n"
    );
    assert!(runtime_dir.join("site/own.py").is_file());
    assert!(runtime_dir.join("COMPLETE").is_file());
    let set_aside: Vec<PathBuf> = std::fs::read_dir(data.join("python"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".retired-")
        })
        .collect();
    assert_eq!(set_aside.len(), 1, "{set_aside:?}");
    assert_eq!(
        std::fs::metadata(set_aside[0].join("site/module.py"))
            .unwrap()
            .ino(),
        cache_inode,
        "the old one set aside whole"
    );

    let digest: oath_core::artifact::ContentDigest =
        format!("blake3:{SKILL_ENVIRONMENT}").parse().unwrap();
    let skills = SkillEnvironments::new(&data);
    let made = skills.installed_own(&digest).unwrap().unwrap();
    assert_eq!(made.dir, skill_dir);
    assert!(files_with_another_name(&skill_dir).is_empty());
    assert_eq!(
        std::fs::read_link(skill_dir.join("python")).unwrap(),
        Path::new("/opt/oath/python/bin/python3")
    );
    assert_eq!(std::fs::metadata(&cached).unwrap().ino(), cache_inode);
    assert!(cached.is_file(), "the cache is left as it is");

    // Given again, each is its own and is not made again.
    let runtime_inode = std::fs::metadata(&runtime_dir).unwrap().ino();
    let skill_inode = std::fs::metadata(&skill_dir).unwrap().ino();
    ManagedPython::new(&data).installed_own().unwrap().unwrap();
    skills.installed_own(&digest).unwrap().unwrap();
    assert_eq!(
        std::fs::metadata(&runtime_dir).unwrap().ino(),
        runtime_inode
    );
    assert_eq!(std::fs::metadata(&skill_dir).unwrap().ino(), skill_inode);
    let absent: oath_core::artifact::ContentDigest =
        format!("blake3:{}", "00".repeat(32)).parse().unwrap();
    assert!(skills.installed_own(&absent).unwrap().is_none());
}

// A folder's environment installed with `uv`'s `--link-mode hardlink`, on the
// filesystem the cache is on, is not taken as made by a person's next add of
// the same packages, which builds it afresh and exchanges it, the linked one
// set aside, so it holds files of its own after.
#[test]
fn a_persons_add_makes_again_an_environment_linked_to_the_cache() {
    use oath_execution::python::cache_links::{Linking, linking};
    let runtime = runtime();
    let folder = Folder::new();
    Wheel::module("lambda", "1.0", &[("lambda_pkg/__init__.py", "V = 1\n")])
        .write(&folder.wheels());
    let environments = folder.environments();
    let made = environments
        .make(&runtime, &requirements(&["lambda"]), &folder.source())
        .unwrap();
    let dir = made.environment.dir.clone();
    let cache = ManagedPython::new(&folder.data()).cache();
    let installed =
        std::process::Command::new(oath_execution::python::provision::find_uv().unwrap())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", folder.dir.path())
            .env("UV_CACHE_DIR", &cache)
            .env("UV_NO_CONFIG", "1")
            .args([
                "pip",
                "install",
                "--quiet",
                "--reinstall",
                "--require-hashes",
                "--no-deps",
                "--only-binary",
                ":all:",
                "--link-mode",
                "hardlink",
                "--no-index",
                "--find-links",
            ])
            .arg(folder.wheels())
            .arg("--python")
            .arg(runtime.dir.join(&runtime.interpreter))
            .arg("--target")
            .arg(dir.join("site"))
            .arg("-r")
            .arg(dir.join("requirements.lock"))
            .output()
            .unwrap();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    assert!(!files_with_another_name(&dir).is_empty(), "linked");
    assert!(matches!(
        linking(&dir, &cache).unwrap(),
        Linking::Linked { .. }
    ));

    let again = environments
        .make(&runtime, &requirements(&["lambda"]), &folder.source())
        .unwrap();
    assert!(again.newly, "built afresh, never taken as made");
    assert_eq!(again.environment, made.environment);
    assert!(files_with_another_name(&dir).is_empty());
    assert_eq!(linking(&dir, &cache).unwrap(), Linking::Own);
    assert_eq!(environments.retired().len(), 1, "the linked one set aside");
}
