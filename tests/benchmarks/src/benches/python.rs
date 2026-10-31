//! A Python kernel's host call, round trip.
//!
//! A kernel in the sandbox, as a session's is, executing code that makes
//! host calls in a loop and times each from inside Python: the call's
//! frame out, the host's answer and the frame back. Also the host's own
//! round trip for a trivial execution. The handler answers at once, so what
//! is measured is the channel and never a capability's work.

use std::path::Path;
use std::time::{Duration, Instant};

use oath_core::eval::{BenchmarkSize, BenchmarkUnit};
use oath_core::process::CommandLine;
use oath_execution::WorkspaceAccess;
use oath_execution::python::kernel::{HostCallHandler, Kernel};
use oath_execution::python::protocol::HostCallError;
use oath_execution::python::provision::{ManagedPython, Runtime};
use oath_execution::supervisor::Launch;

use super::world::World;
use super::{Measured, runtime, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture: an empty namespace, a handler that echoes.
const FIXTURE: u32 = 1;

/// Answers every call at once.
struct Echo;

#[async_trait::async_trait]
impl HostCallHandler for Echo {
    async fn call(
        &mut self,
        _service: &str,
        _method: &str,
        arguments: serde_json::Value,
        _stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<serde_json::Value, HostCallError> {
        Ok(serde_json::json!({ "echo": arguments }))
    }
}

pub(super) fn run(size: BenchmarkSize, dir: &Path, python: &Path) -> BenchResult<Measured> {
    let (calls, executions): (u32, u32) = sized(size, (50, 10), (2_000, 200));
    let managed: Runtime = ManagedPython::new(python).install().map_err(|e| {
        BenchError::from_cause(
            "the managed Python runtime (needs uv, and the network once)",
            e,
        )
    })?;
    let rt = runtime()?;
    let world = World::new(dir, &rt)?;
    let (host_calls, round_trips) = rt.block_on(async {
        let channelled = world
            .supervisor
            .start_channelled(Launch {
                elevated: oath_execution::supervisor::Elevated::none(),
                context: &world.context,
                access: WorkspaceAccess::ReadOnly,
                workspace_root: &world.workspace,
                cwd: "/workspace".into(),
                command: CommandLine {
                    program: managed.sandbox_interpreter(),
                    args: Runtime::kernel_arguments(),
                },
                timeout: Duration::MAX,
                cancel: None,
                python_runtime: Some(managed.dir.clone()),
                extensions: Vec::new(),
                dispatch: None,
                protection: Default::default(),
            })
            .await
            .map_err(|e| BenchError::from_cause("a kernel", e))?;
        let kernel = Kernel::connect(channelled)
            .await
            .map_err(|e| BenchError::from_cause("a kernel", e))?;
        let mut echo = Echo;
        let code = format!(
            "from oath import ProcessHandle\n\
             import time\n\
             samples = []\n\
             for _ in range({calls}):\n    \
                 t = time.perf_counter_ns()\n    \
                 await ProcessHandle('p').status()\n    \
                 samples.append(time.perf_counter_ns() - t)\n\
             ','.join(map(str, samples))"
        );
        let ran = kernel
            .execute("calls", &code, Duration::from_secs(600), None, &mut echo)
            .await
            .map_err(|e| BenchError::from_cause("the host calls", e))?;
        let text = ran.result.ok_or_else(|| {
            BenchError(format!("the host calls returned nothing: {:?}", ran.error))
        })?;
        let host_calls: Vec<u64> = text
            .trim_matches('\'')
            .split(',')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|e| BenchError::from_cause("the host calls' timings", e))?;
        let mut round_trips = Vec::with_capacity(executions as usize);
        for n in 0..executions {
            let started = Instant::now();
            kernel
                .execute(
                    &format!("trip{n}"),
                    "1",
                    Duration::from_secs(30),
                    None,
                    &mut echo,
                )
                .await
                .map_err(|e| BenchError::from_cause("an execution", e))?;
            round_trips.push(started.elapsed());
        }
        kernel.shutdown(Duration::from_secs(5)).await;
        Ok::<_, BenchError>((host_calls, round_trips))
    })?;
    Ok(Measured {
        dimensions: vec![
            Dimension::of("host call", BenchmarkUnit::Nanoseconds, host_calls),
            Dimension::of_durations("trivial execution", &round_trips),
        ],
        fixture_version: FIXTURE,
        python: Some(managed.version.clone()),
    })
}
