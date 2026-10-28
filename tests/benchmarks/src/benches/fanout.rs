//! Durable events delivered to ten attached clients.
//!
//! A daemon on a real socket, ten clients attached to one session, and
//! turns run in it one after another: how long each durable frame takes
//! from the moment it was recorded to its arrival at each client.

use std::path::Path;

use oath_core::eval::BenchmarkSize;
use oath_core::time::{Clock, SystemClock};

use super::world::{Served, answers, attach, create, next, prompt};
use super::{Measured, runtime, sized};
use crate::BenchResult;
use crate::measure::Dimension;

/// The fixture: one session, ten clients, one scripted answer per turn.
const FIXTURE: u32 = 1;

const CLIENTS: usize = 10;

const COMPLETED: &str = "session.assistant_message.completed";
const CAUGHT_UP: &str = "session.caught_up";

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let turns: usize = sized(size, 3, 50);
    let rt = runtime()?;
    let latencies = rt.block_on(async {
        let served = Served::start(dir, &answers(turns)).await?;
        let (owner, mut owner_events) = served.client().await?;
        let session = create(&owner).await?;
        attach(&owner, session).await?;
        while next(&mut owner_events).await?.event.as_str() != CAUGHT_UP {}
        let mut collectors = Vec::with_capacity(CLIENTS);
        let mut clients = Vec::with_capacity(CLIENTS);
        for _ in 0..CLIENTS {
            let (client, mut events) = served.client().await?;
            attach(&client, session).await?;
            while next(&mut events).await?.event.as_str() != CAUGHT_UP {}
            clients.push(client);
            collectors.push(tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut completed = 0usize;
                while completed < turns {
                    let frame = next(&mut events).await?;
                    if let Some(recorded) = frame.recorded_at {
                        seen.push(SystemClock.now().saturating_duration_since(recorded));
                    }
                    if frame.event.as_str() == COMPLETED {
                        completed += 1;
                    }
                }
                Ok::<_, crate::BenchError>(seen)
            }));
        }
        for _ in 0..turns {
            prompt(&owner, session).await?;
            while next(&mut owner_events).await?.event.as_str() != COMPLETED {}
        }
        let mut latencies = Vec::new();
        for collector in collectors {
            latencies.extend(
                collector
                    .await
                    .map_err(|e| crate::BenchError::from_cause("a client", e))??,
            );
        }
        drop(clients);
        served.stop().await;
        Ok::<_, crate::BenchError>(latencies)
    })?;
    Ok(Measured::of(
        FIXTURE,
        vec![Dimension::of_durations(
            "recorded to delivered, ten clients",
            &latencies,
        )],
    ))
}
