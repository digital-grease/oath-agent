//! The session registry and its workers.
//!
//! The design gives a root-session worker the root agent tree, the task graph,
//! the context compiler, working state coordination, the agent scheduler, and
//! the session's process handles. The design says V0 may host that worker
//! in-process behind the `SessionRuntime` abstraction, which is what this does:
//! a [`SessionWorker`] is an identity, a turn queue, and a cancellation handle
//! in front of one [`oath_runtime::SessionRuntime`].
//!
//! # Why a worker exists at all when the runtime is in-process
//!
//! Two reasons that are not about process boundaries.
//!
//! A session's turns must not overlap. `TaskState` carries an optimistic
//! version, so two continuations racing on one session would have one of them
//! lose a write it had already acted on. The worker holds the lock that makes
//! turns serial per session, and it is per session rather than global so two
//! sessions still run at once.
//!
//! And a cancel has to reach a turn that is already running (`session.cancel`).
//! The handle for that belongs beside the turn queue.
//!
//! # Generation
//!
//! The design gives a worker a generation, because "generation prevents stale
//! worker reconnect confusing current session". Nothing reconnects yet, but the
//! counter is what makes a replacement worker distinguishable from the one it
//! replaced, and it costs nothing to be right about now.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use oath_core::ids::{SessionId, WorkerId};
use oath_core::time::{Clock, Timestamp};
use oath_runtime::Cancellation;

/// What a worker is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerStatus {
    /// Registered and able to take work.
    Ready,
    /// Running a continuation.
    Running,
}

/// One root-session worker.
#[derive(Debug)]
pub struct SessionWorker {
    /// Stable identity.
    pub id: WorkerId,
    /// The session it owns.
    pub session_id: SessionId,
    /// Which incarnation this is, counting from one.
    pub generation: u64,
    /// When it was registered.
    pub started_at: Timestamp,
    /// Serializes this session's continuations. Not shared with any other
    /// session, so one long turn cannot stall another session's.
    turn_lock: tokio::sync::Mutex<()>,
    /// The cancellation handles of every continuation this worker holds, queued
    /// or running.
    ///
    /// Queued ones are here too, and deliberately: `session.cancel` is "stop this
    /// session's in-flight work", and a continuation waiting behind another is
    /// work the caller asked to stop. Registering only the running one would let
    /// a cancel be answered and then be followed by a turn the client believed it
    /// had cancelled.
    in_flight: std::sync::Mutex<Vec<(u64, Cancellation)>>,
    /// Which of them runs, for a cancel that names what it is of.
    running: std::sync::Mutex<Option<u64>>,
    /// What ends the work it does that nobody waits for, while it does any.
    idle: std::sync::Mutex<Option<Cancellation>>,
    /// Tickets, so a finishing turn removes its own handle rather than whichever
    /// one happens to be last.
    next_ticket: AtomicU64,
    /// How many callers hold this worker for work they have not finished.
    ///
    /// Retirement waits for this to reach zero. A worker retired while a caller
    /// still held it would let the caller's next continuation and a fresh
    /// worker's run at once, which is the overlap the turn lock exists to stop.
    leases: AtomicU64,
}

impl SessionWorker {
    /// Run `work` as this session's next continuation.
    ///
    /// The cancellation handle is published for the duration, so a
    /// `session.cancel` arriving on another connection reaches the running turn
    /// rather than the next one. What the worker does that nobody waits for is let
    /// go of first.
    pub async fn run_turn<F, Fut, T>(&self, cancellation: Cancellation, work: F) -> T
    where
        F: FnOnce(Cancellation) -> Fut,
        Fut: Future<Output = T>,
    {
        self.let_go_of_idle();
        self.queue(cancellation, work).await
    }

    /// Run `work`, which nobody waits for, as this session's next: whatever is asked
    /// of the session after ends it rather than waiting for it.
    pub async fn run_idle<F, Fut, T>(&self, work: F) -> T
    where
        F: FnOnce(Cancellation) -> Fut,
        Fut: Future<Output = T>,
    {
        let ends = Cancellation::new();
        *(self.idle.lock()).unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ends.clone());
        let outcome = self.queue(ends, work).await;
        *(self.idle.lock()).unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        outcome
    }

    /// End what this worker does that nobody waits for, if it does any.
    pub fn let_go_of_idle(&self) {
        let idle = (self.idle.lock())
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(ends) = idle {
            ends.cancel();
        }
    }

    async fn queue<F, Fut, T>(&self, cancellation: Cancellation, work: F) -> T
    where
        F: FnOnce(Cancellation) -> Fut,
        Fut: Future<Output = T>,
    {
        // Registered *before* the queue, so a cancel arriving while this
        // continuation waits reaches it rather than being answered against an
        // empty worker and then ignored.
        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        self.register(ticket, &cancellation);
        let _queued = self.turn_lock.lock().await;
        self.runs(Some(ticket));
        let outcome = work(cancellation).await;
        self.runs(None);
        self.unregister(ticket);
        outcome
    }

    fn runs(&self, ticket: Option<u64>) {
        *(self.running.lock()).unwrap_or_else(std::sync::PoisonError::into_inner) = ticket;
    }

    /// Ask the continuation that runs to stop, and none that waits behind it: what a client says of
    /// one turn is not of what was asked after it. Whether one runs.
    pub fn cancel_running(&self) -> bool {
        let running = *(self.running.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = (self.in_flight.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let runs = held.iter().find(|(ticket, _)| Some(*ticket) == running);
        if let Some((_, cancellation)) = runs {
            cancellation.cancel();
        }
        runs.is_some()
    }

    fn register(&self, ticket: u64, cancellation: &Cancellation) {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((ticket, cancellation.clone()));
    }

    fn unregister(&self, ticket: u64) {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(held, _)| *held != ticket);
    }

    /// Ask every continuation this worker holds to stop, and report how many
    /// there were.
    ///
    /// Cancelling nothing is not an error: `session.cancel` is "stop what you
    /// are doing", and a session that is already idle has complied. The count is
    /// what lets a caller say which of the two happened.
    pub fn cancel(&self) -> usize {
        let held = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, cancellation) in held.iter() {
            cancellation.cancel();
        }
        held.len()
    }

    /// Ask every continuation this worker holds to stop because its host is
    /// stopping, and report how many there were: each running turn ends at
    /// its next safe boundary `INTERRUPTED`, never `CANCELLED`, and one about
    /// to wait waits.
    pub fn interrupt(&self) -> usize {
        let held = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, cancellation) in held.iter() {
            cancellation.interrupt();
        }
        held.len()
    }

    /// Whether this worker holds any continuation, queued or running.
    #[must_use]
    pub fn status(&self) -> WorkerStatus {
        let busy = !self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty();
        if busy {
            WorkerStatus::Running
        } else {
            WorkerStatus::Ready
        }
    }
}

/// Which sessions have a worker.
///
/// The daemon the session registry. It holds live workers only: the durable
/// question "which sessions exist" is answered by the `sessions` table, and a
/// registry that also tried to answer it would be a second source of truth for
/// something the ledger already owns.
#[derive(Debug)]
pub struct SessionRegistry {
    workers: std::sync::Mutex<HashMap<SessionId, Arc<SessionWorker>>>,
    generations: std::sync::Mutex<HashMap<SessionId, u64>>,
    clock: Arc<dyn Clock>,
    started: AtomicU64,
}

impl SessionRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            workers: std::sync::Mutex::new(HashMap::new()),
            generations: std::sync::Mutex::new(HashMap::new()),
            clock,
            started: AtomicU64::new(0),
        }
    }

    /// The worker for `session_id`, starting one if there is none.
    ///
    /// The caller holds a lease on it until [`SessionRegistry::release`], which
    /// is what stops an idle-worker sweep from retiring one out from under work
    /// that has not started yet.
    pub fn worker_for(&self, session_id: SessionId) -> Arc<SessionWorker> {
        let mut workers = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = workers.get(&session_id) {
            existing.leases.fetch_add(1, Ordering::SeqCst);
            return Arc::clone(existing);
        }
        let generation = {
            let mut generations = self
                .generations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let next = generations.entry(session_id).or_insert(0);
            *next += 1;
            *next
        };
        let worker = Arc::new(SessionWorker {
            id: WorkerId::generate(),
            session_id,
            generation,
            started_at: self.clock.now(),
            turn_lock: tokio::sync::Mutex::new(()),
            in_flight: std::sync::Mutex::new(Vec::new()),
            running: std::sync::Mutex::default(),
            idle: std::sync::Mutex::default(),
            next_ticket: AtomicU64::new(0),
            leases: AtomicU64::new(1),
        });
        workers.insert(session_id, Arc::clone(&worker));
        self.started.fetch_add(1, Ordering::Relaxed);
        worker
    }

    /// The worker for `session_id`, if one is running.
    #[must_use]
    pub fn running(&self, session_id: SessionId) -> Option<Arc<SessionWorker>> {
        self.workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session_id)
            .map(Arc::clone)
    }

    /// Give up a lease taken by [`SessionRegistry::worker_for`], retiring the
    /// worker when it was the last one and nothing is queued.
    ///
    /// Without this, a daemon that has served many sessions holds a worker for
    /// every one it has ever run, none of which is doing anything. The lease
    /// count is what makes the sweep safe: it runs under the same lock
    /// `worker_for` takes, so a worker cannot be retired between another
    /// caller's lookup and its first turn.
    pub fn release(&self, session_id: SessionId) {
        let mut workers = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(worker) = workers.get(&session_id) else {
            return;
        };
        let remaining = worker.leases.fetch_sub(1, Ordering::SeqCst) - 1;
        if remaining == 0 && worker.status() == WorkerStatus::Ready {
            workers.remove(&session_id);
        }
    }

    /// Retire a session's worker regardless of leases.
    ///
    /// The next call to [`SessionRegistry::worker_for`] starts a fresh one at
    /// the next generation, which is what counter is for.
    pub fn retire(&self, session_id: SessionId) -> Option<Arc<SessionWorker>> {
        self.workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session_id)
    }

    /// Forget a deleted session: its worker retired and its generation's
    /// count dropped, since it will never have another.
    pub fn forget(&self, session_id: SessionId) {
        self.retire(session_id);
        self.generations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session_id);
    }

    /// Every live worker.
    #[must_use]
    pub fn live(&self) -> Vec<Arc<SessionWorker>> {
        self.workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(Arc::clone)
            .collect()
    }

    /// How many workers have been started since this daemon booted.
    #[must_use]
    pub fn started(&self) -> u64 {
        self.started.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::time::FixedClock;

    fn registry() -> SessionRegistry {
        SessionRegistry::new(Arc::new(FixedClock::frozen(Timestamp::UNIX_EPOCH)))
    }

    // A deleted session is forgotten whole, its worker and the count of its
    // generations, since it has no more.
    #[test]
    fn a_deleted_session_is_forgotten_whole() {
        let registry = registry();
        let session = SessionId::generate();
        let worker = registry.worker_for(session);
        registry.release(session);
        drop(worker);
        let _held = registry.worker_for(session);
        registry.forget(session);
        assert!(registry.running(session).is_none());
        assert!(registry.generations.lock().unwrap().get(&session).is_none());
    }

    #[test]
    fn one_session_has_one_worker() {
        let registry = registry();
        let session = SessionId::generate();
        let first = registry.worker_for(session);
        let second = registry.worker_for(session);
        assert_eq!(first.id, second.id, "a session is not served twice at once");
        assert_eq!(registry.started(), 1);
    }

    #[test]
    fn a_replacement_worker_has_a_later_generation() {
        // Generation is what distinguishes a live worker from the one it
        // replaced, so a stale message cannot be taken for a current one.
        let registry = registry();
        let session = SessionId::generate();
        let first = registry.worker_for(session);
        registry.retire(session);
        let second = registry.worker_for(session);
        assert_ne!(first.id, second.id);
        assert_eq!(second.generation, first.generation + 1);
    }

    // What a session's worker does that nobody waits for ends as soon as anything else is asked of the session, whether it runs
    // or is still to, and a turn is never ended by it.
    #[tokio::test]
    async fn what_nobody_waits_for_gives_way_to_what_is_asked() {
        let registry = registry();
        let worker = registry.worker_for(SessionId::generate());
        let until_it_ends = |ends: Cancellation| async move {
            ends.cancelled().await;
            "let go of"
        };
        let (idle, turn) = tokio::join!(worker.run_idle(until_it_ends), async {
            tokio::task::yield_now().await;
            let turn = Cancellation::new();
            worker
                .run_turn(turn, |turn| async move { turn.is_cancelled() })
                .await
        });
        assert_eq!((idle, turn), ("let go of", false));
        // A person's other act, which is no turn.
        let (idle, ()) = tokio::join!(worker.run_idle(until_it_ends), async {
            tokio::task::yield_now().await;
            worker.let_go_of_idle();
        });
        assert_eq!(idle, "let go of");
        worker.let_go_of_idle();
        let after = worker.run_turn(
            Cancellation::new(),
            |turn| async move { turn.is_cancelled() },
        );
        assert!(!after.await, "nothing is left to end a turn by");
    }

    #[tokio::test]
    async fn turns_on_one_session_do_not_overlap() {
        // Two continuations racing would have one lose an optimistic write on
        // TaskState that it had already acted on.
        let registry = registry();
        let worker = registry.worker_for(SessionId::generate());
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let inside = Arc::new(AtomicU64::new(0));

        let mut handles = Vec::new();
        for n in 0..4u64 {
            let worker = Arc::clone(&worker);
            let observed = Arc::clone(&observed);
            let inside = Arc::clone(&inside);
            handles.push(tokio::spawn(async move {
                worker
                    .run_turn(Cancellation::new(), |_| async move {
                        let concurrent = inside.fetch_add(1, Ordering::SeqCst) + 1;
                        tokio::task::yield_now().await;
                        observed.lock().unwrap().push(concurrent);
                        inside.fetch_sub(1, Ordering::SeqCst);
                        n
                    })
                    .await
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        let seen = observed.lock().unwrap().clone();
        assert_eq!(seen.len(), 4);
        assert!(
            seen.iter().all(|&concurrent| concurrent == 1),
            "two turns were inside one session's worker at once: {seen:?}"
        );
    }

    #[tokio::test]
    async fn cancelling_an_idle_session_is_not_a_failure() {
        let registry = registry();
        let worker = registry.worker_for(SessionId::generate());
        assert_eq!(worker.cancel(), 0, "nothing was running");
        assert_eq!(worker.status(), WorkerStatus::Ready);
    }

    #[tokio::test]
    async fn a_cancel_reaches_a_continuation_that_is_still_queued() {
        // The one a client actually hits: prompt, prompt, cancel. Registering
        // only the running turn would answer the cancel and then run the queued
        // one anyway.
        let registry = registry();
        let worker = registry.worker_for(SessionId::generate());
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());

        let first = {
            let worker = Arc::clone(&worker);
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                worker
                    .run_turn(Cancellation::new(), |_| async move {
                        started.notify_one();
                        release.notified().await;
                    })
                    .await;
            })
        };
        started.notified().await;

        let queued_saw_cancellation = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&queued_saw_cancellation);
        let second = {
            let worker = Arc::clone(&worker);
            tokio::spawn(async move {
                worker
                    .run_turn(Cancellation::new(), |cancellation| async move {
                        observed.store(cancellation.is_cancelled(), Ordering::SeqCst);
                    })
                    .await;
            })
        };
        // Wait until the queued turn has registered.
        while worker.cancel() < 2 {
            tokio::task::yield_now().await;
        }
        release.notify_one();
        first.await.unwrap();
        second.await.unwrap();
        assert!(
            queued_saw_cancellation.load(Ordering::SeqCst),
            "the queued continuation started already cancelled"
        );
    }

    #[tokio::test]
    async fn an_idle_worker_is_retired_when_the_last_caller_lets_go() {
        // A daemon that has served many sessions must not hold a worker for
        // every session it has ever run.
        let registry = registry();
        let session = SessionId::generate();
        let worker = registry.worker_for(session);
        drop(worker);
        registry.release(session);
        assert!(
            registry.running(session).is_none(),
            "an idle worker with no holder is gone"
        );

        // And a worker someone else is still holding is not taken away.
        let held = registry.worker_for(session);
        let _second = registry.worker_for(session);
        registry.release(session);
        assert!(
            registry.running(session).is_some(),
            "a worker another caller holds stays"
        );
        drop(held);
    }

    #[tokio::test]
    async fn a_cancel_reaches_the_turn_already_running() {
        let registry = registry();
        let worker = registry.worker_for(SessionId::generate());
        let started = Arc::new(tokio::sync::Notify::new());
        let waiting = Arc::clone(&started);
        let running = Arc::clone(&worker);
        let turn = tokio::spawn(async move {
            running
                .run_turn(Cancellation::new(), |cancellation| async move {
                    waiting.notify_one();
                    while !cancellation.is_cancelled() {
                        tokio::task::yield_now().await;
                    }
                    "stopped"
                })
                .await
        });
        started.notified().await;
        assert_eq!(worker.status(), WorkerStatus::Running);
        assert_eq!(worker.cancel(), 1, "a running turn is cancellable");
        assert_eq!(turn.await.unwrap(), "stopped");
    }
}
