//! A daemon's cold start.
//!
//! From an empty data directory to a client negotiated on its socket: the
//! store created and migrated, recovery at start, the runtime built, the
//! socket bound and the handshake answered.

use std::path::Path;
use std::time::Instant;

use oath_core::eval::BenchmarkSize;

use super::world::{Served, answers};
use super::{Measured, runtime, sized};
use crate::BenchResult;
use crate::measure::Dimension;

/// The fixture: an empty data directory and workspace each time.
const FIXTURE: u32 = 1;

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let starts: usize = sized(size, 3, 20);
    let rt = runtime()?;
    let samples = rt.block_on(async {
        let mut samples = Vec::with_capacity(starts);
        for n in 0..starts {
            let home = super::directory(&dir.join(n.to_string()))?;
            let started = Instant::now();
            let served = Served::start(&home, &answers(1)).await?;
            let client = served.client().await?;
            samples.push(started.elapsed());
            drop(client);
            served.stop().await;
        }
        Ok::<_, crate::BenchError>(samples)
    })?;
    Ok(Measured::of(
        FIXTURE,
        vec![Dimension::of_durations(
            "cold start to a negotiated client",
            &samples,
        )],
    ))
}
