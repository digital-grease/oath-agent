//! Pausing a session's running children while their parent works.
//!
//! When a child's `QUESTION` or `BLOCKED` ends its parent's join early, the
//! parent's model runs again and its children pause: each finishes the step
//! it is in, its model call or its operation, and starts no other until its
//! parent waits on a join again. A child's turn passes the gate at each step
//! boundary; while the gate is closed, it parks there. The host closes the
//! gate, waits until every running child has parked or ended, runs the
//! parent, and opens it again. A paused child keeps its running slot.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::watch;

use crate::Cancellation;

/// The gate a session's running children pass at each step boundary.
#[derive(Debug)]
pub(crate) struct PauseGate {
    paused: watch::Sender<bool>,
    parked: AtomicUsize,
    /// Bumped whenever a child parks or leaves the gate, so the host waiting
    /// for every child to park hears of each.
    moved: watch::Sender<u64>,
}

impl PauseGate {
    /// An open gate.
    pub(crate) fn new() -> Self {
        Self {
            paused: watch::Sender::new(false),
            parked: AtomicUsize::new(0),
            moved: watch::Sender::new(0),
        }
    }

    /// Close the gate: children park at their next step boundary.
    pub(crate) fn pause(&self) {
        self.paused.send_replace(true);
    }

    /// Open the gate: parked children go on where they stopped.
    pub(crate) fn resume(&self) {
        self.paused.send_replace(false);
    }

    /// Close the gate or open it, waking no one when it is so already: for a
    /// join from the parent's code that drives the children its parent's
    /// wake paused, opening the gate while it waits and closing it once it
    /// has what it waits for.
    pub(crate) fn set_paused(&self, paused: bool) {
        self.paused.send_if_modified(|now| {
            let changed = *now != paused;
            *now = paused;
            changed
        });
    }

    /// How many children are parked at the gate now.
    pub(crate) fn parked(&self) -> usize {
        self.parked.load(Ordering::SeqCst)
    }

    /// Hear of each child that parks or leaves the gate.
    pub(crate) fn watch(&self) -> watch::Receiver<u64> {
        self.moved.subscribe()
    }

    /// Pass the gate: at once while it is open; while it is closed, park
    /// until it opens or `cancellation` is raised, which a paused child
    /// must still hear (the person's `agent.cancel`, its parent's end).
    pub(crate) async fn pass(&self, cancellation: &Cancellation) {
        // A step boundary yields once, so the host driving this child hears
        // of a message it just sent before it takes another step, whether or
        // not its last step had to wait for anything.
        tokio::task::yield_now().await;
        let mut paused = self.paused.subscribe();
        if !*paused.borrow_and_update() {
            return;
        }
        self.parked.fetch_add(1, Ordering::SeqCst);
        self.moved.send_modify(|n| *n += 1);
        loop {
            if !*paused.borrow_and_update() || cancellation.is_cancelled() {
                break;
            }
            tokio::select! {
                changed = paused.changed() => if changed.is_err() { break },
                () = cancellation.cancelled() => break,
            }
        }
        self.parked.fetch_sub(1, Ordering::SeqCst);
        self.moved.send_modify(|n| *n += 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // An open gate holds no one; a closed one parks a child until it opens, and
    // counts it parked meanwhile.
    #[tokio::test]
    async fn a_closed_gate_parks_a_child_until_it_opens() {
        let gate = std::sync::Arc::new(PauseGate::new());
        let never = Cancellation::new();
        gate.pass(&never).await;
        assert_eq!(gate.parked(), 0);

        gate.pause();
        let mut moved = gate.watch();
        let parked = std::sync::Arc::clone(&gate);
        let child = tokio::spawn(async move { parked.pass(&Cancellation::new()).await });
        while gate.parked() == 0 {
            moved.changed().await.unwrap();
        }
        assert!(!child.is_finished(), "parked while the gate is closed");
        gate.resume();
        child.await.unwrap();
        assert_eq!(gate.parked(), 0);
    }

    // A paused child still hears its cancellation.
    #[tokio::test]
    async fn a_parked_child_hears_its_cancellation() {
        let gate = PauseGate::new();
        gate.pause();
        let cancelled = Cancellation::new();
        cancelled.cancel();
        gate.pass(&cancelled).await;
        assert_eq!(gate.parked(), 0);
    }
}
