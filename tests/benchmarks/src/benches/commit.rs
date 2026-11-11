//! SQLite event transaction latency.
//!
//! One event committed per transaction, under the store's own durability
//! mode, as every ledger write commits: the latency of each, and how many
//! commit in a second, measured over batches.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use oath_core::eval::{BenchmarkSize, BenchmarkUnit};
use oath_core::event::{DomainEvent, NewEvent, RecoveryStarted, StreamRef};
use oath_core::time::{Clock, SystemClock};
use oath_store::{Database, DatabaseConfig, EventWriter};

use super::{Measured, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture: an empty store, one small system event per commit.
const FIXTURE: u32 = 1;

/// Commits per throughput sample.
const BATCH: usize = 50;

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let commits: usize = sized(size, 200, 5_000);
    let db = Arc::new(
        Database::open(DatabaseConfig::new(dir.join("state.db")))
            .map_err(|e| BenchError::from_cause("a store", e))?,
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let writer = EventWriter::new(db, Arc::clone(&clock), 64);
    let mut latencies = Vec::with_capacity(commits);
    let mut throughput = Vec::new();
    let mut batch = Instant::now();
    for n in 1..=commits {
        let started = Instant::now();
        writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    clock.now(),
                    DomainEvent::RecoveryStarted(RecoveryStarted::default()),
                )
                .build(),
                Vec::new(),
            )
            .map_err(|e| BenchError::from_cause("a commit", e))?;
        latencies.push(started.elapsed());
        if n % BATCH == 0 {
            let seconds = batch.elapsed().as_secs_f64().max(1e-9);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            throughput.push((BATCH as f64 / seconds) as u64);
            batch = Instant::now();
        }
    }
    Ok(Measured::of(
        FIXTURE,
        vec![
            Dimension::of_durations("commit", &latencies),
            Dimension::of("commits per second", BenchmarkUnit::PerSecond, throughput),
        ],
    ))
}
