//! A session's events replayed to a client attaching from the start.
//!
//! A session with a history of turns, then clients attaching one after
//! another with no cursor, each until the daemon says it has caught up.

use std::path::Path;
use std::time::Instant;

use oath_core::eval::BenchmarkSize;

use super::world::{Served, answers, attach, create, next, prompt};
use super::{Measured, runtime, sized};
use crate::BenchResult;
use crate::measure::Dimension;

/// The fixture: one session of scripted turns.
const FIXTURE: u32 = 1;

const COMPLETED: &str = "session.assistant_message.completed";
const CAUGHT_UP: &str = "session.caught_up";

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let (turns, attaches): (usize, usize) = sized(size, (5, 5), (200, 30));
    let rt = runtime()?;
    let samples = rt.block_on(async {
        let served = Served::start(dir, &answers(turns)).await?;
        let (owner, mut owner_events) = served.client().await?;
        let session = create(&owner).await?;
        attach(&owner, session).await?;
        while next(&mut owner_events).await?.event.as_str() != CAUGHT_UP {}
        for _ in 0..turns {
            prompt(&owner, session).await?;
            while next(&mut owner_events).await?.event.as_str() != COMPLETED {}
        }
        let mut samples = Vec::with_capacity(attaches);
        for _ in 0..attaches {
            let (client, mut events) = served.client().await?;
            let started = Instant::now();
            attach(&client, session).await?;
            while next(&mut events).await?.event.as_str() != CAUGHT_UP {}
            samples.push(started.elapsed());
        }
        served.stop().await;
        Ok::<_, crate::BenchError>(samples)
    })?;
    Ok(Measured::of(
        FIXTURE,
        vec![Dimension::of_durations(
            &format!("attach and replay {turns} turns"),
            &samples,
        )],
    ))
}
