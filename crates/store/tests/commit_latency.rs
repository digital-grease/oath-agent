//! What an fsync at every commit costs (event commit p50/p95/p99).
//!
//! Not a check: timing depends on the disk, so it is ignored, and run by
//! hand to record a measurement:
//!
//! ```text
//! cargo test -p oath-store --release --test integration commit_latency -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::event::{ContentRef, DomainEvent, NewEvent, StreamRef, UserMessageReceived};
use oath_core::ids::SessionId;
use oath_core::testing::DeterministicWorld;
use oath_core::time::{FixedClock, Timestamp};
use oath_store::{Database, DatabaseConfig, EventWriter, SynchronousMode};

/// Commits measured per mode, after as many unmeasured to warm the file.
const COMMITS: usize = 500;

fn measure(mode: SynchronousMode) -> Vec<Duration> {
    // On the disk the build is on, not a `/tmp` that may be memory, where an
    // fsync costs nothing.
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("temp dir");
    let mut config = DatabaseConfig::new(dir.path().join("state.db"));
    config.synchronous = mode;
    let db = Arc::new(Database::open(config).expect("open db"));
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = EventWriter::new(db, clock.clone(), 64);
    let world = DeterministicWorld::new(7);
    let session: SessionId = world.next_id();
    let commit = || {
        writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session),
                    oath_core::time::Clock::now(clock.as_ref()),
                    DomainEvent::UserMessageReceived(UserMessageReceived {
                        files: Vec::new(),
                        integration_prompt: None,
                        integration_prompt_answer: None,
                        content: ContentRef::inline("a message of ordinary length").unwrap(),
                        attachments: Vec::new(),
                    }),
                )
                .id(world.next_id())
                .session(session)
                .build(),
                Vec::new(),
            )
            .expect("commit");
    };
    for _ in 0..COMMITS {
        commit();
    }
    let mut times: Vec<Duration> = (0..COMMITS)
        .map(|_| {
            let began = Instant::now();
            commit();
            began.elapsed()
        })
        .collect();
    times.sort();
    times
}

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    sorted[(sorted.len() * p / 100).min(sorted.len() - 1)]
}

#[test]
#[ignore = "a measurement, by hand: timing depends on the disk"]
#[expect(clippy::print_stdout, reason = "the measurement is what it prints")]
fn an_fsync_at_every_commit_is_measured_against_the_wal_default() {
    for (name, mode) in [
        ("FULL", SynchronousMode::Full),
        ("NORMAL", SynchronousMode::Normal),
    ] {
        let times = measure(mode);
        println!(
            "{name:>6}: p50 {:?}, p95 {:?}, p99 {:?} over {COMMITS} commits",
            percentile(&times, 50),
            percentile(&times, 95),
            percentile(&times, 99),
        );
    }
}
