//! `LOOP_ITERATION`: one loop iteration's host overhead with the scripted
//! model, the model's time excluded, at 1,000, 10,000 and 100,000 session
//! events and a fixed context.
//!
//! Each size is a host of its own, its session seeded to the size
//! ([`super::long`]). A measured turn is asked the same words each time and
//! its model answers at once, so it runs exactly one iteration of the loop:
//! planning, routing and compiling the context, the invocation, and the
//! decision, with the turn's own start and end around them, the smallest
//! unit a host runs. The context is fixed: the transcript's tail is a
//! fixed number of messages and the instruction the same, so what grows
//! with the session is what the host reads to make it, the session's whole
//! lineage (`turn.rs`'s `recent_fragments`, `read_history`) with an
//! artifact query per event (`event.rs`'s "Known costs"). The model's own
//! time, each invocation from its start to its end as the store records
//! them, is taken out of each sample; with the scripted model it is
//! little.
//!
//! Beside each size's iterations, one read of the session's whole history
//! as an iteration makes it (`EventStore::read_history`), timed alone in
//! the same rounds, says how much of an iteration that read is; it must
//! read at least the size it names, or the run fails.
//!
//! **Interleaved.** One round runs a turn at each size in turn, smallest
//! first, and the medians are over the rounds, so a change in the machine
//! during a run reaches every size alike. Before the first round each
//! session runs one turn unmeasured, which writes the checkpoint its seeded
//! messages are due (`checkpoint::due`); a later checkpoint falls due every
//! few rounds, as in a session that goes on, and is in the samples.

use std::path::Path;

use oath_core::eval::BenchmarkSize;

use super::long::LongSession;
use super::{Measured, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture's version.
const FIXTURE: u32 = 1;

/// The sizes, in session events, and the rounds over them.
const fn plan(size: BenchmarkSize) -> (&'static [usize], usize) {
    sized(size, (&[1_000], 3), (&[1_000, 10_000, 100_000], 9))
}

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let (sizes, rounds) = plan(size);
    let mut hosts = Vec::with_capacity(sizes.len());
    for &events in sizes {
        // The warm turn and the rounds' turns, each one scripted answer.
        let host = LongSession::new(&dir.join(format!("{events}")), rounds + 1)?;
        host.seed_to(events)?;
        host.turn()?;
        hosts.push((
            events,
            host,
            Vec::with_capacity(rounds),
            Vec::with_capacity(rounds),
        ));
    }
    for _ in 0..rounds {
        for (events, host, iterations, reads) in &mut hosts {
            let time = host.turn()?;
            if time.calls != 1 {
                return Err(BenchError(format!(
                    "a turn made {} invocations, not one",
                    time.calls
                )));
            }
            iterations.push(time.host());
            let (read, read_events) = host.read_history()?;
            if read_events < *events {
                return Err(BenchError(format!(
                    "a read of a session of {events} events read {read_events}"
                )));
            }
            reads.push(read);
        }
    }
    let mut dimensions = Vec::with_capacity(2 * hosts.len());
    for (events, _, iterations, reads) in &hosts {
        dimensions.push(Dimension::of_durations(&dimension(*events), iterations));
        dimensions.push(Dimension::of_durations(&read_dimension(*events), reads));
    }
    Ok(Measured::of(FIXTURE, dimensions))
}

/// The dimension of one read of the session's history at `events`.
#[must_use]
pub fn read_dimension(events: usize) -> String {
    format!("one read of the session's history at {events} session events")
}

/// The dimension measured at `events`.
#[must_use]
pub fn dimension(events: usize) -> String {
    format!(
        "a loop iteration's host overhead at {events} session events, the model's time excluded"
    )
}
