//! A sandboxed one-shot `exec`, start to exit, and what put on its path.
//!
//! Every launch goes through the trampoline that joins the sandbox's cgroup
//! and hands bubblewrap the syscall filter, after a trial launch of `true`
//! built the same way; a launch over a writable workspace also walks it for
//! protected paths before it is mounted and again once the process has
//! ended. The dimensions:
//!
//! - **a sandboxed exec, start to exit**: `/bin/sh -c 'exit 0'` over an
//!   empty workspace mounted read-only, registered, sandboxed, supervised
//!   and recorded: the launch as a whole;
//! - **a sandbox prepared, its trial launch included**: the backend's
//!   check of the spec and its trial launch alone, the part of the first
//!   that builds the sandbox ("sandbox construction");
//! - **a sandboxed exec over a writable workspace, start to exit**: the
//!   first over the fixture's workspace mounted writable, its nested
//!   repositories' `.git`s bound read-only, both walks included;
//! - **the protected-path walk at launch** and **the walk afterwards**, each
//!   alone over the same workspace, nothing created between them.
//!
//! The workspace is the fixture: at the smoke size 200 files in 20
//! directories with 2 nested repositories, at the full size 50,000 files in
//! 2,000 directories, two levels deep, with 20 nested repositories, each
//! file 64 bytes. **Provisional**: a mid-sized project's source tree, with
//! no build output; a workspace holding a `target/` or `node_modules/` is
//! larger, and the walks grow with the number of directories and entries
//! they list.
//!
//! A host without the sandbox runs nothing, so this fails there rather than
//! measuring something else.

use std::path::Path;
use std::time::{Duration, Instant};

use oath_core::eval::BenchmarkSize;
use oath_core::process::{CommandLine, ProcessStatus};
use oath_execution::WorkspaceAccess;
use oath_execution::protected::{ProtectedWatch, Protection, Quarantine, launch_walk};
use oath_execution::sandbox::{HostBindings, SandboxBackend as _, SystemLayout, derive_spec};
use oath_execution::supervisor::Launch;

use super::world::World;
use super::{Measured, runtime, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture: an empty workspace, `/bin/sh -c 'exit 0'`; from version 2,
/// with the writable workspace described above and the dimensions that
/// measure the launch's parts.
const FIXTURE: u32 = 2;

/// The workspace's shape at a size: directories, files in each, nested
/// repositories.
const fn shape(size: BenchmarkSize) -> (usize, usize, usize) {
    sized(size, (20, 10, 2), (2_000, 25, 20))
}

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let runs: usize = sized(size, 5, 100);
    let walks: usize = sized(size, 5, 30);
    let rt = runtime()?;
    let world = World::new(dir, &rt)?;
    let project = dir.join("project");
    populate(&project, shape(size))?;
    let project = std::fs::canonicalize(&project)
        .map_err(|e| BenchError::from_cause("the fixture's workspace", e))?;

    let exec = rt.block_on(launches(
        &world,
        &world.workspace,
        WorkspaceAccess::ReadOnly,
        runs,
    ))?;
    let prepared = rt.block_on(preparations(&world, runs))?;
    let writable = rt.block_on(launches(&world, &project, WorkspaceAccess::ReadWrite, runs))?;
    let (at_launch, afterwards) = walked(&world, &project, walks)?;
    Ok(Measured::of(
        FIXTURE,
        vec![
            Dimension::of_durations("sandboxed exec, start to exit", &exec),
            Dimension::of_durations("sandbox prepared, its trial launch included", &prepared),
            Dimension::of_durations(
                "sandboxed exec over a writable workspace, start to exit",
                &writable,
            ),
            Dimension::of_durations("protected-path walk at launch", &at_launch),
            Dimension::of_durations("protected-path walk afterwards", &afterwards),
        ],
    ))
}

/// Make the fixture's workspace at `root`: `dirs` directories, two levels
/// deep, each holding `files` files of 64 bytes, and `nested` of them a
/// repository with a `.git` of its own.
fn populate(root: &Path, (dirs, files, nested): (usize, usize, usize)) -> BenchResult<()> {
    let fail = |e: std::io::Error| BenchError::from_cause("the fixture's workspace", e);
    let line = [b'x'; 64];
    for d in 0..dirs {
        let dir = root.join(format!("pkg{:03}/mod{d:04}", d % 100));
        std::fs::create_dir_all(&dir).map_err(fail)?;
        for f in 0..files {
            std::fs::write(dir.join(format!("file{f:03}.rs")), line).map_err(fail)?;
        }
        if d < nested {
            let git = dir.join(".git");
            std::fs::create_dir_all(git.join("objects")).map_err(fail)?;
            std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").map_err(fail)?;
            std::fs::write(git.join("config"), "[core]\n\tbare = false\n").map_err(fail)?;
        }
    }
    Ok(())
}

/// `runs` one-shot launches of `/bin/sh -c 'exit 0'` over `workspace`
/// mounted as `access`, each timed from the supervisor's call to its
/// return.
async fn launches(
    world: &World,
    workspace: &Path,
    access: WorkspaceAccess,
    runs: usize,
) -> BenchResult<Vec<Duration>> {
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let started = Instant::now();
        let ran = world
            .supervisor
            .run(Launch {
                elevated: oath_execution::supervisor::Elevated::none(),
                context: &world.context,
                access,
                workspace_root: workspace,
                cwd: "/workspace".into(),
                command: CommandLine {
                    program: "/bin/sh".into(),
                    args: vec!["-c".into(), "exit 0".into()],
                },
                timeout: Duration::from_secs(30),
                cancel: None,
                python_runtime: None,
                extensions: Vec::new(),
                dispatch: None,
                protection: Protection::fixed(),
            })
            .await
            .map_err(|e| BenchError::from_cause("a sandboxed exec", e))?;
        if ran.status != ProcessStatus::Exited {
            return Err(BenchError(format!("the process ended {:?}", ran.status)));
        }
        if !ran.protected_paths.is_empty() {
            return Err(BenchError(format!(
                "the fixture's workspace changed: {:?}",
                ran.protected_paths
            )));
        }
        samples.push(started.elapsed());
    }
    Ok(samples)
}

/// `runs` preparations of the read-only spec the first dimension launches
/// under, each the backend's check and its trial launch of `true`.
async fn preparations(world: &World, runs: usize) -> BenchResult<Vec<Duration>> {
    let backend = oath_execution::BubblewrapBackend::locate();
    let layout = SystemLayout::discover();
    let spec = derive_spec(WorkspaceAccess::ReadOnly, false, &layout);
    let bindings = HostBindings {
        shared: None,
        tools: None,
        files: None,
        reader: None,
        looked_at: None,
        workspace_root: world.workspace.clone(),
        layout,
        python_runtime: None,
        extensions: std::collections::BTreeMap::new(),
        reserved: oath_execution::reserved::ReservedDirectories::new(Vec::<(
            std::path::PathBuf,
            String,
        )>::new()),
        egress: None,
        masks: None,
        landlock: None,
        toolchain: None,
    };
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let started = Instant::now();
        let prepared = backend
            .prepare(&spec, &bindings)
            .await
            .map_err(|refusal| BenchError(format!("a sandbox was refused: {refusal:?}")))?;
        samples.push(started.elapsed());
        drop(prepared);
    }
    Ok(samples)
}

/// `runs` walks of `workspace` at launch and as many afterwards, under the
/// fixed protection, each alone.
fn walked(
    world: &World,
    workspace: &Path,
    runs: usize,
) -> BenchResult<(Vec<Duration>, Vec<Duration>)> {
    let (mut at_launch, mut afterwards) = (Vec::with_capacity(runs), Vec::with_capacity(runs));
    let protection = Protection::fixed();
    for _ in 0..runs {
        let started = Instant::now();
        let launch = launch_walk(workspace, &protection, &world.context, true)
            .map_err(|e| BenchError::from_cause("the walk at launch", e))?;
        at_launch.push(started.elapsed());
        if launch.bound().len() != shape_nested(workspace) {
            return Err(BenchError(format!(
                "the walk bound {} paths",
                launch.bound().len()
            )));
        }
        let watch = ProtectedWatch::new(
            oath_core::ids::ProcessId::generate(),
            world.context,
            launch,
            Quarantine::none(),
        );
        let started = Instant::now();
        let walked = watch.check(false);
        afterwards.push(started.elapsed());
        if !walked.is_empty() {
            return Err(BenchError(format!("the walk afterwards found {walked:?}")));
        }
    }
    Ok((at_launch, afterwards))
}

/// How many nested repositories the fixture at `workspace` holds.
fn shape_nested(workspace: &Path) -> usize {
    std::fs::read_dir(workspace)
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|pkg| {
            std::fs::read_dir(pkg.path())
                .into_iter()
                .flatten()
                .flatten()
        })
        .filter(|module| module.path().join(".git").is_dir())
        .count()
}
