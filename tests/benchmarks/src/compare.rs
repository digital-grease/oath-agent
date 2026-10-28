//! Comparing a result with its baseline, dimension by dimension.
//!
//! A regression is never one aggregate number: each dimension says whether
//! it got better, stayed the same or got worse, by its median. One may be
//! accepted when it buys correctness, security or quality, and an accepted
//! regression is still shown, with the reason a person gave.
//!
//! Two results from different environments are not compared at all
//! ([`crate::environment::Environment::comparable`]): a different machine or
//! build is not a regression.

use serde::{Deserialize, Serialize};

use oath_core::eval::BenchmarkAcceptanceEntry;

use crate::result::BenchmarkResult;

/// How far a median may move the worse way before it is a regression, in
/// percent.
///
/// **Provisional**: no threshold. A tenth is larger than the run-to-run spread
/// of these benchmarks' medians on a quiet machine, and smaller than any
/// slowdown a person would notice; controlled hardware may warrant a tighter
/// one.
pub const TOLERANCE_PERCENT: u64 = 10;

/// What happened to one dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Change {
    /// Better by more than the tolerance.
    Better,
    /// Within the tolerance.
    Same,
    /// Worse by more than the tolerance.
    Worse,
    /// In one result and not the other.
    Unmatched,
}

/// One dimension, both results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DimensionChange {
    /// Which.
    pub dimension: String,
    /// The baseline's median, when it has the dimension.
    pub baseline_p50: Option<u64>,
    /// The result's median, when it has the dimension.
    pub current_p50: Option<u64>,
    /// The change in the median, in percent of the baseline's, signed.
    pub percent: Option<i64>,
    /// What it amounts to.
    pub change: Change,
    /// Why a person accepted it, when it is a regression they accepted.
    pub accepted: Option<String>,
}

/// A result against its baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparison {
    /// The baseline.
    pub baseline: String,
    /// The result.
    pub current: String,
    /// Each dimension, by name.
    pub dimensions: Vec<DimensionChange>,
}

impl Comparison {
    /// The regressions no one accepted.
    #[must_use]
    pub fn unaccepted_regressions(&self) -> Vec<&DimensionChange> {
        self.dimensions
            .iter()
            .filter(|d| d.change == Change::Worse && d.accepted.is_none())
            .collect()
    }
}

/// `current` against `baseline`, with the acceptances recorded for
/// `current`'s regressions.
#[must_use]
pub fn compare(
    baseline: &BenchmarkResult,
    current: &BenchmarkResult,
    accepted: &[BenchmarkAcceptanceEntry],
) -> Comparison {
    let mut names: Vec<&str> = baseline
        .dimensions
        .iter()
        .chain(&current.dimensions)
        .map(|d| d.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    let dimensions = names
        .into_iter()
        .map(|name| {
            let (b, c) = (baseline.dimension(name), current.dimension(name));
            let (change, percent) = match (b, c) {
                (Some(b), Some(c)) => {
                    let percent = percent_change(b.p50, c.p50);
                    let worse = if c.higher_is_better() {
                        -percent
                    } else {
                        percent
                    };
                    let tolerance = i64::try_from(TOLERANCE_PERCENT).unwrap_or(i64::MAX);
                    (
                        if worse > tolerance {
                            Change::Worse
                        } else if worse < -tolerance {
                            Change::Better
                        } else {
                            Change::Same
                        },
                        Some(percent),
                    )
                }
                _ => (Change::Unmatched, None),
            };
            DimensionChange {
                dimension: name.to_owned(),
                baseline_p50: b.map(|d| d.p50),
                current_p50: c.map(|d| d.p50),
                percent,
                change,
                accepted: (change == Change::Worse)
                    .then(|| {
                        accepted
                            .iter()
                            .rev()
                            .find(|a| a.result_id == current.id && a.dimension == name)
                            .map(|a| a.reason.clone())
                    })
                    .flatten(),
            }
        })
        .collect();
    Comparison {
        baseline: baseline.id.clone(),
        current: current.id.clone(),
        dimensions,
    }
}

/// `current` relative to `baseline`, in percent, signed; a baseline of zero
/// counts any rise as a full one.
fn percent_change(baseline: u64, current: u64) -> i64 {
    if baseline == 0 {
        return if current == 0 { 0 } else { 100 };
    }
    let delta = i128::from(current) - i128::from(baseline);
    i64::try_from(delta * 100 / i128::from(baseline)).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environment::Environment;
    use crate::measure::Dimension;
    use oath_core::eval::{Benchmark, BenchmarkSize, BenchmarkUnit};

    fn result(dimensions: Vec<Dimension>) -> BenchmarkResult {
        BenchmarkResult::seal(
            Benchmark::EventCommit,
            BenchmarkSize::Smoke,
            Environment::read(std::path::Path::new("."), 1, None),
            dimensions,
            oath_core::time::Timestamp::UNIX_EPOCH,
        )
        .unwrap()
    }

    fn timed(name: &str, p50: u64) -> Dimension {
        Dimension::of(name, BenchmarkUnit::Nanoseconds, vec![p50])
    }

    // Dimensional, each by its median, throughput read the other way, and an
    // accepted regression still shown with its reason.
    #[test]
    fn each_dimension_is_judged_alone_and_an_accepted_regression_stays_visible() {
        let baseline = result(vec![
            timed("commit", 100),
            timed("replay", 100),
            Dimension::of("throughput", BenchmarkUnit::PerSecond, vec![1_000]),
        ]);
        let current = result(vec![
            timed("commit", 150),
            timed("replay", 105),
            Dimension::of("throughput", BenchmarkUnit::PerSecond, vec![800]),
            timed("new", 1),
        ]);
        let accepted = [BenchmarkAcceptanceEntry {
            result_id: current.id.clone(),
            dimension: "commit".into(),
            reason: "an fsync per commit, for durability".into(),
            accepted_by: oath_core::principal::LOCAL_USER,
            accepted_at: oath_core::time::Timestamp::UNIX_EPOCH,
        }];
        let comparison = compare(&baseline, &current, &accepted);
        let change = |name: &str| {
            comparison
                .dimensions
                .iter()
                .find(|d| d.dimension == name)
                .unwrap()
                .clone()
        };
        assert_eq!(change("commit").change, Change::Worse);
        assert_eq!(change("commit").percent, Some(50));
        assert!(change("commit").accepted.is_some());
        assert_eq!(change("replay").change, Change::Same);
        assert_eq!(change("throughput").change, Change::Worse);
        assert_eq!(change("new").change, Change::Unmatched);
        let open: Vec<&str> = comparison
            .unaccepted_regressions()
            .iter()
            .map(|d| d.dimension.as_str())
            .collect();
        assert_eq!(open, ["throughput"]);
    }
}
