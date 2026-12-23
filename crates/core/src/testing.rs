//! Deterministic construction helpers for tests.
//!
//! The design requires deterministic testing, depends on being able to replay an
//! identical sequence. Every identifier and timestamp a test needs must
//! therefore be reproducible.
//!
//! This module is compiled unconditionally because no crate in this workspace is
//! published; nothing here should be used on a live path.

use crate::ids::TypedId;
use crate::time::{FixedClock, Timestamp};

/// A reproducible source of identifiers and timestamps.
///
/// Identifiers are derived from a seed and a counter rather than from randomness
/// and the wall clock, so two runs of the same test produce byte-identical
/// records. They keep the UUID version-7 layout so that ordering behaves the
/// same way it does in production.
#[derive(Debug)]
pub struct DeterministicWorld {
    seed: u64,
    counter: std::cell::Cell<u64>,
    clock: FixedClock,
}

impl DeterministicWorld {
    /// A world seeded with `seed`, whose clock starts at the Unix epoch and
    /// advances one millisecond per read.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            counter: std::cell::Cell::new(0),
            clock: FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000),
        }
    }

    /// The world's clock.
    #[must_use]
    pub const fn clock(&self) -> &FixedClock {
        &self.clock
    }

    /// The next identifier of type `T`.
    ///
    /// Successive calls produce increasing UUIDs, matching the time-ordering
    /// property real UUIDv7 identifiers have.
    pub fn next_id<T: TypedId>(&self) -> T {
        let n = self.counter.get();
        self.counter.set(n + 1);
        // The counter in the high bits, so the ordering matches v7's, laid out
        // as a seeded source lays it.
        T::from_uuid(crate::ids::seeded_uuid(self.seed, n.wrapping_add(1)))
    }

    /// Rewind the world so a test can replay from the start.
    pub fn reset(&self) {
        self.counter.set(0);
        self.clock.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{SessionId, TaskId};
    use crate::time::Clock;

    #[test]
    fn the_same_seed_replays_identically() {
        let a = DeterministicWorld::new(7);
        let b = DeterministicWorld::new(7);
        for _ in 0..8 {
            assert_eq!(a.next_id::<SessionId>(), b.next_id::<SessionId>());
            assert_eq!(a.clock().now(), b.clock().now());
        }
    }

    #[test]
    fn different_seeds_diverge() {
        let a = DeterministicWorld::new(1);
        let b = DeterministicWorld::new(2);
        assert_ne!(a.next_id::<SessionId>(), b.next_id::<SessionId>());
    }

    #[test]
    fn generated_ids_keep_the_v7_layout_and_ordering() {
        let world = DeterministicWorld::new(42);
        let ids: Vec<TaskId> = (0..16).map(|_| world.next_id()).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(
            ids, sorted,
            "deterministic ids must sort in mint order like UUIDv7"
        );
        for id in &ids {
            assert_eq!(id.as_uuid().get_version_num(), 7);
        }
    }

    #[test]
    fn reset_replays_the_same_sequence() {
        let world = DeterministicWorld::new(3);
        let first: Vec<SessionId> = (0..4).map(|_| world.next_id()).collect();
        world.reset();
        let second: Vec<SessionId> = (0..4).map(|_| world.next_id()).collect();
        assert_eq!(first, second);
    }
}
