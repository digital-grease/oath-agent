//! A sandboxed one-shot `exec`, start to exit.
//!
//! A shell that exits at once, run as every process is: registered,
//! sandboxed over the workspace, supervised and recorded. A host without
//! the sandbox runs nothing, so this fails there rather than measuring
//! something else.

use std::path::Path;
use std::time::{Duration, Instant};

use oath_core::eval::BenchmarkSize;
use oath_core::process::{CommandLine, ProcessStatus};
use oath_execution::WorkspaceAccess;
use oath_execution::supervisor::Launch;

use super::world::World;
use super::{Measured, runtime, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture: an empty workspace, `/bin/sh -c 'exit 0'`.
const FIXTURE: u32 = 1;

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let runs: usize = sized(size, 5, 100);
    let rt = runtime()?;
    let world = World::new(dir, &rt)?;
    let samples = rt.block_on(async {
        let mut samples = Vec::with_capacity(runs);
        for _ in 0..runs {
            let started = Instant::now();
            let ran = world
                .supervisor
                .run(Launch {
                    elevated: oath_execution::supervisor::Elevated::none(),
                    context: &world.context,
                    access: WorkspaceAccess::ReadOnly,
                    workspace_root: &world.workspace,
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
                    protection: Default::default(),
                })
                .await
                .map_err(|e| BenchError::from_cause("a sandboxed exec", e))?;
            if ran.status != ProcessStatus::Exited {
                return Err(BenchError(format!("the process ended {:?}", ran.status)));
            }
            samples.push(started.elapsed());
        }
        Ok(samples)
    })?;
    Ok(Measured::of(
        FIXTURE,
        vec![Dimension::of_durations(
            "sandboxed exec, start to exit",
            &samples,
        )],
    ))
}
