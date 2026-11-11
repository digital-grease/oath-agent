//! What two benchmarks of long sessions share: a host whose session holds an exact
//! count of events, seeded through the store.
//!
//! A session of 100,000 events is not made by running 100,000 turns. The
//! host runs one real turn against the scripted model, the session's
//! opening, and every event its prompt recorded is the template, the
//! person's message and the turn's start and end among them: each seeded
//! turn is a copy of them under a turn of its own, committed through the host's own
//! [`EventWriter`] a thousand events to a transaction, as fast as the store
//! allows. What a loop iteration reads back is then what a long session of
//! such turns holds: their messages, their records' events, an artifact
//! query for each. No current-state row is written for a seeded turn, and
//! none is needed: the loop reads a session's past from its ledger.
//!
//! A count is exact or refused: the seeding stops within a template where
//! the count falls, the session's events are counted back from the ledger
//! after, and a count the opening alone exceeds, or one the ledger does not
//! hold after, fails the benchmark rather than measure another size.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::event::{EventEnvelope, NewEvent, StreamRef};
use oath_core::ids::{SessionId, TurnId};
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, SystemClock};
use oath_runtime::restore_points::UndoSettings;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime as _,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, SqliteEventStore};

use super::world::answers;
use super::{directory, runtime};
use crate::{BenchError, BenchResult};

/// Events committed in one transaction while seeding.
///
/// **Provisional**: large enough that a transaction's own cost, its fsync
/// under `synchronous=FULL`, is a small share of each event's, small
/// enough that no seeding transaction holds the writer for long.
pub const SEED_BATCH: usize = 1_000;

/// What each measured turn is asked, the same every time: with the
/// transcript's tail of fixed length, the context is fixed whatever the
/// session's size.
pub const INSTRUCTION: &str = "go on";

/// A host with one session, its events seeded to a count.
pub struct LongSession {
    /// The store.
    pub db: Arc<Database>,
    /// Its writer, the host's own.
    pub writer: Arc<EventWriter>,
    /// Its artifacts.
    pub artifacts: Arc<dyn ArtifactStore>,
    /// Its clock, the system's.
    pub clock: Arc<dyn Clock>,
    /// The host.
    pub runtime: InProcessSessionRuntime,
    /// The session seeded.
    pub session_id: SessionId,
    /// Where the host's files are.
    pub dir: PathBuf,
    events: SqliteEventStore,
    template: Vec<EventEnvelope>,
    rt: tokio::runtime::Runtime,
}

impl std::fmt::Debug for LongSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LongSession")
            .field("dir", &self.dir)
            .field("session_id", &self.session_id)
            .field("template", &self.template.len())
            .finish_non_exhaustive()
    }
}

/// One measured turn: how long the host took, and how much of that was
/// the model's.
#[derive(Debug, Clone, Copy)]
pub struct TurnTime {
    /// The turn.
    pub turn_id: TurnId,
    /// The turn, start to end, as its caller waits for it.
    pub wall: Duration,
    /// Its invocations' own time, each from its start to its end as the
    /// store records them.
    pub model: Duration,
    /// Model invocations it made.
    pub calls: u64,
}

impl TurnTime {
    /// The host's overhead: the turn without its model's time.
    #[must_use]
    pub fn host(&self) -> Duration {
        self.wall.saturating_sub(self.model)
    }
}

impl LongSession {
    /// A host in `dir`, its scripted model answering `turns` turns after
    /// the opening, and a session whose opening turn has run.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] where the host cannot start or its opening
    /// turn does not complete.
    pub fn new(dir: &Path, turns: usize) -> BenchResult<Self> {
        let dir = directory(dir)?;
        let workspace = directory(&dir.join("workspace"))?;
        let fail =
            |what: &'static str| move |e: oath_store::StoreError| BenchError::from_cause(what, e);
        let db = Arc::new(
            Database::open(DatabaseConfig::new(dir.join("state.db"))).map_err(fail("a store"))?,
        );
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(dir.join("artifacts"), Arc::clone(&db), Arc::clone(&clock))
                .map_err(fail("an artifact store"))?,
        );
        // No restore points: a span's scans are `RESTORE_POINT`'s, and
        // here would measure the folder rather than the session.
        let settings = UndoSettings {
            enabled: false,
            ..UndoSettings::host()
        };
        let rt = runtime()?;
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            Arc::clone(&clock),
            RuntimeConfig::new(
                &workspace,
                ModelSource::Scripted {
                    script: answers(turns + 1),
                },
            )
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .with_state_dir(dir.join("state"))
            .with_undo(settings),
        )
        .map_err(|e| BenchError::from_cause("a runtime", e))?;
        let session_id = rt
            .block_on(runtime.create_session("benchmark"))
            .map_err(|e| BenchError::from_cause("a session", e))?;
        let events = SqliteEventStore::from_writer(&writer);
        let created = events
            .read(&EventQuery::for_session(session_id))
            .map_err(fail("the session's events"))?
            .len();
        let opening = rt
            .block_on(runtime.prompt(session_id, INSTRUCTION, Cancellation::new()))
            .map_err(|e| BenchError::from_cause("the opening turn", e))?;
        if opening.outcome != LoopOutcome::TurnComplete {
            return Err(BenchError(format!(
                "the opening turn ended {:?}: {:?}",
                opening.outcome, opening.failure
            )));
        }
        // Everything the opening prompt recorded, the person's message and
        // the turn's start and end among it, whether or not each names
        // the turn.
        let template: Vec<EventEnvelope> = events
            .read(&EventQuery::for_session(session_id))
            .map_err(fail("the opening's events"))?
            .into_iter()
            .skip(created)
            .collect();
        if !template
            .iter()
            .any(|envelope| envelope.turn_id == Some(opening.turn_id))
        {
            return Err(BenchError("the opening turn recorded no events".to_owned()));
        }
        Ok(Self {
            db,
            writer,
            artifacts,
            clock,
            runtime,
            session_id,
            dir,
            events,
            template,
            rt,
        })
    }

    /// The events the session holds, counted from the ledger.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] where the ledger cannot be read.
    pub fn count(&self) -> BenchResult<usize> {
        self.events
            .read(&EventQuery::for_session(self.session_id))
            .map(|all| all.len())
            .map_err(|e| BenchError::from_cause("the session's events", e))
    }

    /// Seed the session to exactly `target` events, copies of its opening
    /// turn under turns of their own, [`SEED_BATCH`] to a transaction; and
    /// how long the seeding took.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] for a count the session already holds more
    /// than, a commit that fails, or a ledger that does not hold `target`
    /// after: a benchmark is never measured at another size than it names.
    pub fn seed_to(&self, target: usize) -> BenchResult<Duration> {
        let started = Instant::now();
        let held = self.count()?;
        if target < held {
            return Err(BenchError(format!(
                "a session of {target} events cannot be seeded: it already holds {held}"
            )));
        }
        let mut left = target - held;
        let mut batch = Vec::with_capacity(SEED_BATCH);
        while left > 0 {
            let turn = TurnId::generate();
            for envelope in self.template.iter().take(left) {
                batch.push((copy_into(envelope, self.session_id, turn), Vec::new()));
                if batch.len() == SEED_BATCH {
                    self.commit(std::mem::take(&mut batch))?;
                }
            }
            left = left.saturating_sub(self.template.len());
        }
        if !batch.is_empty() {
            self.commit(batch)?;
        }
        let seeded = self.count()?;
        if seeded != target {
            return Err(BenchError(format!(
                "the session was seeded to {target} events and holds {seeded}"
            )));
        }
        Ok(started.elapsed())
    }

    fn commit(&self, batch: Vec<(NewEvent, Vec<oath_store::StateMutation>)>) -> BenchResult<()> {
        self.writer
            .commit_all(batch)
            .map(drop)
            .map_err(|e| BenchError::from_cause("seeding the session", e))
    }

    /// Run one turn of the session, its model answering at once: one loop
    /// iteration; and how long it took, its model's time apart.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] where the turn fails or does not complete in
    /// the one call it is scripted for.
    pub fn turn(&self) -> BenchResult<TurnTime> {
        let started = Instant::now();
        let outcome = self
            .rt
            .block_on(
                self.runtime
                    .prompt(self.session_id, INSTRUCTION, Cancellation::new()),
            )
            .map_err(|e| BenchError::from_cause("a turn", e))?;
        let wall = started.elapsed();
        if outcome.outcome != LoopOutcome::TurnComplete || outcome.model_calls != 1 {
            return Err(BenchError(format!(
                "a turn ended {:?} after {} model calls: {:?}",
                outcome.outcome, outcome.model_calls, outcome.failure
            )));
        }
        let reader = self
            .db
            .reader()
            .map_err(|e| BenchError::from_cause("a reader", e))?;
        let invocations =
            oath_store::repository::inference::list_invocations_for_turn(&reader, outcome.turn_id)
                .map_err(|e| BenchError::from_cause("the turn's invocations", e))?;
        let mut model = Duration::ZERO;
        for (invocation, _) in &invocations {
            let ended = invocation
                .completed_at
                .ok_or_else(|| BenchError("a completed turn's invocation has no end".to_owned()))?;
            model += ended.saturating_duration_since(invocation.started_at);
        }
        Ok(TurnTime {
            turn_id: outcome.turn_id,
            wall,
            model,
            calls: invocations.len() as u64,
        })
    }

    /// One read of the session's whole history, as each iteration's
    /// `recent_fragments` makes it (`EventStore::read_history`): how long,
    /// and how many events it read.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] where the ledger cannot be read.
    pub fn read_history(&self) -> BenchResult<(Duration, usize)> {
        let started = Instant::now();
        let all = self
            .events
            .read_history(self.session_id, None, None)
            .map_err(|e| BenchError::from_cause("the session's history", e))?;
        Ok((started.elapsed(), all.len()))
    }

    /// Run `future` on this host's async runtime.
    pub fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        self.rt.block_on(future)
    }

    /// The opening turn's events.
    #[must_use]
    pub fn template(&self) -> &[EventEnvelope] {
        &self.template
    }
}

/// `envelope` as a new event of `session`'s `turn`: a fresh identity, the
/// turn's own stream where it was on a turn's, the session's where it was
/// on a session's, the turn named where it named one, everything else as
/// it was.
#[must_use]
pub fn copy_into(envelope: &EventEnvelope, session: SessionId, turn: TurnId) -> NewEvent {
    let stream = if envelope.stream.turn_id().is_some() {
        StreamRef::turn(turn)
    } else if envelope.stream.session_id().is_some() {
        StreamRef::session(session)
    } else {
        envelope.stream.clone()
    };
    let mut event = NewEvent::builder(stream, envelope.occurred_at, envelope.payload.clone())
        .sensitivity(envelope.sensitivity)
        .build();
    event.principal_id = envelope.principal_id;
    event.session_id = Some(session);
    event.turn_id = envelope.turn_id.map(|_| turn);
    event.task_id = envelope.task_id;
    event.agent_id = envelope.agent_id;
    event.workspace_id = envelope.workspace_id;
    event.causation_id = envelope.causation_id;
    event.correlation_id = envelope.correlation_id;
    event.artifact_refs.clone_from(&envelope.artifact_refs);
    event
}
