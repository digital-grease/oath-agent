//! `WRITER_HOLD`: the store's writer's longest hold while a long session's work
//! holds it, and the commit latency of a concurrent session meanwhile.
//!
//! One writer serves every session of a host (`db.rs`), so what one session's
//! work holds it for, every other session's next commit waits for. The hold is
//! timed around the writer's guard itself, from its taking to its drop, by the
//! store's `bench-writer-hold` feature, which only this crate enables: a host
//! built without the benchmarks has no timer ([`oath_store::WriterHolds`]).
//! Every holder counts, the concurrent session's own commits among them.
//!
//! Each size is a host of its own, made afresh each round, its session
//! seeded to the size ([`super::long`]) and given a fixed corpus of the
//! person's memories, then three pieces of work, each measured alone:
//!
//! - **writing a checkpoint**: a turn of the session, whose context is due
//!   a checkpoint over every message the seeding left before the tail
//!   (`checkpoint::due`), which the turn writes; a run fails where it wrote
//!   none;
//! - **rebuilding doctor's derived indexes**, as `oath doctor --repair`
//!   does: memory's text index and the restore store's holders
//!   ([`oath_store::doctor`]);
//! - **deleting the session**, as `oath session delete` does, its scrub of
//!   the file and the log included (`EventWriter::delete_session`); a run
//!   fails where the session's events are still there after.
//!
//! Throughout each, a second session of the same host commits one event
//! after another through the same writer, a pause of [`PACE`] between
//! them, and each commit's latency is kept: what a session waits to record
//! its next step while the other's work holds the writer.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use oath_core::eval::BenchmarkSize;
use oath_core::event::{EventEnvelope, NewEvent};
use oath_core::ids::SessionId;
use oath_core::memory::{MemoryType, ScopeAnswer};
use oath_core::principal::LOCAL_USER;
use oath_runtime::memory::MemoryHost;
use oath_runtime::{Cancellation, SessionRuntime as _};
use oath_store::{Database, EventQuery, EventStore, EventWriter, SqliteEventStore};

use super::long::LongSession;
use super::{Measured, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture's version.
const FIXTURE: u32 = 1;

/// The pause between the concurrent session's commits.
///
/// **Provisional**: a session recording its steps as fast as a turn makes
/// them, a few hundred a second, so its commits meet whatever holds the
/// writer without themselves holding it most of the time.
pub const PACE: Duration = Duration::from_millis(2);

/// The sizes, in session events, the memories each host holds, and the
/// rounds over them.
const fn plan(size: BenchmarkSize) -> (&'static [usize], usize, usize) {
    sized(
        size,
        (&[1_000], 50, 1),
        (&[1_000, 10_000, 100_000], 1_000, 3),
    )
}

/// What one size measured over the rounds.
#[derive(Debug, Default)]
struct Samples {
    holds: [Vec<Duration>; 3],
    commits: [Vec<Duration>; 3],
}

/// The three pieces of work, in the order each round does them.
const WORK: [Work; 3] = [Work::Checkpoint, Work::Rebuild, Work::Delete];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Work {
    Checkpoint,
    Rebuild,
    Delete,
}

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let (sizes, memories, rounds) = plan(size);
    let mut samples: Vec<Samples> = sizes.iter().map(|_| Samples::default()).collect();
    for round in 0..rounds {
        for (n, &events) in sizes.iter().enumerate() {
            let host_dir = dir.join(format!("{round}-{events}"));
            {
                let host = LongSession::new(&host_dir, 1)?;
                host.seed_to(events)?;
                remember(&host, memories)?;
                let concurrent = host
                    .block_on(host.runtime.create_session("concurrent"))
                    .map_err(|e| BenchError::from_cause("a concurrent session", e))?;
                let event = first_event(&host, concurrent)?;
                for (w, work) in WORK.into_iter().enumerate() {
                    let (hold, commits) = measure(&host, &event, || act(&host, work))?;
                    samples[n].holds[w].push(hold);
                    samples[n].commits[w].extend(commits);
                }
            }
            // A host of 100,000 events is a large file: each round's goes
            // once it is measured.
            let _ = std::fs::remove_dir_all(&host_dir);
        }
    }
    let mut dimensions = Vec::new();
    for (&events, measured) in sizes.iter().zip(&samples) {
        for (w, work) in WORK.into_iter().enumerate() {
            dimensions.push(Dimension::of_durations(
                &hold_dimension(work_words(work), events),
                &measured.holds[w],
            ));
            dimensions.push(Dimension::of_durations(
                &commit_dimension(work_words(work), events),
                &measured.commits[w],
            ));
        }
    }
    Ok(Measured::of(FIXTURE, dimensions))
}

/// The work, as a dimension names it.
const fn work_words(work: Work) -> &'static str {
    match work {
        Work::Checkpoint => "writing a checkpoint",
        Work::Rebuild => "rebuilding doctor's derived indexes",
        Work::Delete => "deleting the session",
    }
}

/// The writer's longest hold while `work` is done over a session of
/// `events`.
#[must_use]
pub fn hold_dimension(work: &str, events: usize) -> String {
    format!("the writer's longest hold {work}, a session of {events} events")
}

/// A concurrent session's commit while `work` is done over a session of
/// `events`.
#[must_use]
pub fn commit_dimension(work: &str, events: usize) -> String {
    format!("a concurrent session's commit while {work}, a session of {events} events")
}

/// Every dimension name, at `events`, in the order a run gives them.
#[must_use]
pub fn dimensions(events: usize) -> Vec<String> {
    WORK.into_iter()
        .flat_map(|work| {
            [
                hold_dimension(work_words(work), events),
                commit_dimension(work_words(work), events),
            ]
        })
        .collect()
}

/// `memories` of the person's facts, remembered in the seeded session.
fn remember(host: &LongSession, memories: usize) -> BenchResult<()> {
    let fail =
        |what: &'static str| move |e: oath_runtime::RuntimeError| BenchError::from_cause(what, e);
    let memory = MemoryHost::new(
        Arc::clone(&host.db),
        Arc::clone(&host.writer),
        Arc::clone(&host.artifacts),
        Arc::clone(&host.clock),
    );
    let origin = memory
        .person_in_session(LOCAL_USER, host.session_id)
        .map_err(fail("the person's origin"))?;
    for n in 0..memories {
        memory
            .remember(
                &origin,
                &format!("the service numbered {n} listens on port {}", 8_000 + n),
                MemoryType::Fact,
                ScopeAnswer::Project,
            )
            .map_err(fail("remembering"))?;
    }
    Ok(())
}

/// The concurrent session's first event, which it commits again and again.
fn first_event(host: &LongSession, session: SessionId) -> BenchResult<EventEnvelope> {
    SqliteEventStore::from_writer(&host.writer)
        .read(&EventQuery::for_session(session))
        .map_err(|e| BenchError::from_cause("the concurrent session's events", e))?
        .into_iter()
        .next()
        .ok_or_else(|| BenchError("the concurrent session recorded nothing".to_owned()))
}

/// The writer's longest hold while `work` runs, and each commit the
/// concurrent session made meanwhile.
fn measure(
    host: &LongSession,
    event: &EventEnvelope,
    work: impl FnOnce() -> BenchResult<()>,
) -> BenchResult<(Duration, Vec<Duration>)> {
    let stop = Arc::new(AtomicBool::new(false));
    let committer = {
        let stop = Arc::clone(&stop);
        let writer = Arc::clone(&host.writer);
        let event = event.clone();
        std::thread::spawn(move || commit_until(&writer, &event, &stop))
    };
    let (done, longest, holds) = hold_during(&host.db, work);
    stop.store(true, Ordering::SeqCst);
    let commits = committer
        .join()
        .map_err(|_| BenchError("the concurrent session's thread panicked".to_owned()))??;
    done?;
    if holds == 0 {
        return Err(BenchError("the work never held the writer".to_owned()));
    }
    if commits.is_empty() {
        return Err(BenchError(
            "the concurrent session committed nothing meanwhile".to_owned(),
        ));
    }
    Ok((longest, commits))
}

/// What `work` returns, the writer's longest hold while it ran, and how
/// many holds there were: whatever held the writer before is not counted.
pub fn hold_during<T>(db: &Database, work: impl FnOnce() -> T) -> (T, Duration, u64) {
    db.writer_holds().take();
    let done = work();
    let (longest, holds) = db.writer_holds().take();
    (done, longest, holds)
}

/// Commit `event` again, [`PACE`] apart, until `stop`; each commit's
/// latency.
fn commit_until(
    writer: &EventWriter,
    event: &EventEnvelope,
    stop: &AtomicBool,
) -> BenchResult<Vec<Duration>> {
    let mut latencies = Vec::new();
    // At least one, so the work meets a commit however quickly it ends.
    loop {
        let started = Instant::now();
        writer
            .commit(again(event), Vec::new())
            .map_err(|e| BenchError::from_cause("the concurrent session's commit", e))?;
        latencies.push(started.elapsed());
        if stop.load(Ordering::SeqCst) {
            return Ok(latencies);
        }
        std::thread::sleep(PACE);
    }
}

/// `event` once more, under a fresh identity, appended to its stream.
fn again(event: &EventEnvelope) -> NewEvent {
    let mut new = NewEvent::builder(
        event.stream.clone(),
        event.occurred_at,
        event.payload.clone(),
    )
    .sensitivity(event.sensitivity)
    .build();
    new.principal_id = event.principal_id;
    new.session_id = event.session_id;
    new.turn_id = event.turn_id;
    new.task_id = event.task_id;
    new.agent_id = event.agent_id;
    new.workspace_id = event.workspace_id;
    new.correlation_id = event.correlation_id;
    new
}

/// Do `work` over the host's seeded session, and check it was done.
fn act(host: &LongSession, work: Work) -> BenchResult<()> {
    match work {
        Work::Checkpoint => {
            let turn = host.turn()?;
            let reader = host
                .db
                .reader()
                .map_err(|e| BenchError::from_cause("a reader", e))?;
            let written = oath_store::repository::context::latest(&reader, host.session_id)
                .map_err(|e| BenchError::from_cause("the session's checkpoint", e))?
                .is_some_and(|checkpoint| checkpoint.turn_id == Some(turn.turn_id));
            if !written {
                return Err(BenchError(
                    "the turn wrote no checkpoint over the seeded session".to_owned(),
                ));
            }
        }
        Work::Rebuild => {
            oath_store::doctor::rebuild_memory_index(&host.db)
                .map_err(|e| BenchError::from_cause("rebuilding memory's index", e))?;
            oath_store::doctor::rebuild_restore_holders(&host.db, &host.dir.join("restore"))
                .map_err(|e| BenchError::from_cause("rebuilding the restore holders", e))?;
        }
        Work::Delete => {
            let deleted = host
                .block_on(host.runtime.delete(
                    LOCAL_USER,
                    host.session_id,
                    true,
                    Cancellation::new(),
                ))
                .map_err(|e| BenchError::from_cause("deleting the session", e))?;
            if !deleted.deleted || host.count()? != 0 {
                return Err(BenchError(
                    "the session's events were still there after its deletion".to_owned(),
                ));
            }
        }
    }
    Ok(())
}
