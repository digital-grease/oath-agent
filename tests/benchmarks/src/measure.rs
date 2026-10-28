//! Samples and their percentiles ("p50/p95", "p50/p95/p99").
//!
//! Percentiles are by nearest rank over the sorted samples, so each is a
//! value that was observed, never an interpolation, and the same samples
//! give the same numbers everywhere.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use oath_core::eval::BenchmarkUnit;

/// One dimension of a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dimension {
    /// What it measures, unique within its benchmark.
    pub name: String,
    /// In what.
    pub unit: BenchmarkUnit,
    /// How many samples.
    pub samples: u32,
    /// The median.
    pub p50: u64,
    /// The 95th percentile.
    pub p95: u64,
    /// The 99th percentile.
    pub p99: u64,
    /// The least.
    pub min: u64,
    /// The most.
    pub max: u64,
}

impl Dimension {
    /// `samples` of `name` in `unit`.
    ///
    /// # Panics
    ///
    /// Panics on no samples: a dimension measured nothing is a bug in its
    /// benchmark.
    #[must_use]
    pub fn of(name: &str, unit: BenchmarkUnit, mut samples: Vec<u64>) -> Self {
        assert!(!samples.is_empty(), "{name} took no samples");
        samples.sort_unstable();
        Self {
            name: name.to_owned(),
            unit,
            samples: u32::try_from(samples.len()).unwrap_or(u32::MAX),
            p50: percentile(&samples, 50),
            p95: percentile(&samples, 95),
            p99: percentile(&samples, 99),
            min: samples[0],
            max: samples[samples.len() - 1],
        }
    }

    /// Durations, in nanoseconds.
    #[must_use]
    pub fn of_durations(name: &str, samples: &[Duration]) -> Self {
        Self::of(
            name,
            BenchmarkUnit::Nanoseconds,
            samples.iter().map(|d| nanos(*d)).collect(),
        )
    }

    /// Whether more is better.
    #[must_use]
    pub const fn higher_is_better(&self) -> bool {
        matches!(self.unit, BenchmarkUnit::PerSecond)
    }
}

/// `duration` in nanoseconds, saturating.
#[must_use]
pub fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// The `q`th percentile, by nearest rank, of `sorted`.
#[must_use]
pub fn percentile(sorted: &[u64], q: u32) -> u64 {
    let n = sorted.len();
    // Nearest rank: the smallest value with at least q% of samples at or
    // below it.
    let rank = (u64::from(q) * n as u64).div_ceil(100).max(1);
    sorted[usize::try_from(rank - 1).unwrap_or(0).min(n - 1)]
}

/// How long `f` takes, `iterations` times.
pub fn time<F: FnMut()>(iterations: u32, mut f: F) -> Vec<Duration> {
    (0..iterations)
        .map(|_| {
            let started = Instant::now();
            f();
            started.elapsed()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_are_by_nearest_rank_and_observed() {
        let samples: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&samples, 50), 50);
        assert_eq!(percentile(&samples, 95), 95);
        assert_eq!(percentile(&samples, 99), 99);
        assert_eq!(percentile(&[7], 99), 7);
        let d = Dimension::of("x", BenchmarkUnit::Nanoseconds, vec![3, 1, 2]);
        assert_eq!((d.min, d.p50, d.max, d.samples), (1, 2, 3, 3));
    }
}
