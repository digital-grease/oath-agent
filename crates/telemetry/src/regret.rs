//! Routing regret.
//!
//! Regret is measured in evaluation only, never by the production router
//! exploring. A run whose router chose among several eligible routes is run
//! again on each other one, each held to it, and every run's utility is
//! scored by the person's configured routing preferences: quality from its
//! oracles, cost and latency from the run, each relative to the dearest and
//! slowest of the routes compared, as the router weighs them. The utility of
//! the best route less that of the one the router chose is the regret.
//!
//! # Exact, and unknown where it is
//!
//! Utilities and regret are parts per million. A route whose oracles could
//! not all be decided has no utility, and then the regret is unknown rather
//! than computed over the routes that could be scored. A cost that could
//! not be told is taken as the dearest, and a latency not measured as the
//! fastest, as the router takes them.

use serde::{Deserialize, Serialize};

use crate::eval::{EvalRunId, EvalRunRecord, Timing, Verdict};

/// The regret format this build writes.
pub const REGRET_FORMAT_VERSION: u32 = 1;

/// The whole of a relative scale, as the router's.
const SCALE: u64 = 1_000;

/// A regret study's identity, derived from its body.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RegretId(String);

impl RegretId {
    /// The prefix every regret identity carries.
    pub const PREFIX: &'static str = "routing-regret_";

    /// The placeholder a body is digested with.
    #[must_use]
    pub fn unsealed() -> Self {
        Self(String::new())
    }

    /// An identity from a digest's textual form.
    #[must_use]
    pub fn from_digest(digest: &str) -> Self {
        Self(format!("{}{digest}", Self::PREFIX))
    }

    /// The textual form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RegretId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// How much of a route's quality its cost and its latency may each take, as
/// percentages: the person's routing preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtilityWeights {
    /// The dearest route loses this share of its quality.
    pub cost_weight: u32,
    /// The slowest loses this share of what is left.
    pub latency_weight: u32,
}

/// What one route's run did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteOutcome {
    /// The deployment, by its configured name.
    pub deployment: String,
    /// The run.
    pub run_id: EvalRunId,
    /// Its oracles' passes, of all its oracles, in parts per million:
    /// `None` when any could not be decided.
    pub quality_ppm: Option<u32>,
    /// What it cost, in micro-units, when that could be told.
    pub cost_micros: Option<u64>,
    /// How long it took, when a real clock measured it.
    pub wall_time_ms: Option<u64>,
}

impl RouteOutcome {
    /// `run`'s outcome on `deployment`, costing `cost_micros`.
    #[must_use]
    pub fn of(deployment: &str, run: &EvalRunRecord, cost_micros: Option<u64>) -> Self {
        let total = run.oracle_results.len();
        let passed = run
            .oracle_results
            .iter()
            .filter(|r| r.verdict == Verdict::Pass)
            .count();
        let decided = run
            .oracle_results
            .iter()
            .all(|r| r.verdict != Verdict::Unknown);
        let quality_ppm = (decided && total > 0)
            .then(|| u32::try_from(passed as u64 * 1_000_000 / total as u64).unwrap_or(u32::MAX));
        let wall_time_ms = (run.timing == Timing::Measured).then(|| {
            u64::try_from(
                run.ended_at
                    .saturating_duration_since(run.started_at)
                    .as_millis(),
            )
            .unwrap_or(u64::MAX)
        });
        Self {
            deployment: deployment.to_owned(),
            run_id: run.id.clone(),
            quality_ppm,
            cost_micros,
            wall_time_ms,
        }
    }
}

/// One route and its utility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteUtility {
    /// What its run did.
    pub outcome: RouteOutcome,
    /// Its utility in parts per million, when its quality is known.
    pub utility_ppm: Option<u32>,
}

/// A routing regret study of one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRegret {
    /// Identity from the body.
    pub id: RegretId,
    /// [`REGRET_FORMAT_VERSION`].
    pub format_version: u32,
    /// The case.
    pub case_id: String,
    /// Its version.
    pub case_version: u32,
    /// The weights utility was scored by.
    pub weights: UtilityWeights,
    /// The deployment the router chose.
    pub selected: String,
    /// Every route, the chosen first.
    pub routes: Vec<RouteUtility>,
    /// The route of highest utility, when every utility is known.
    pub best: Option<String>,
    /// The best route's utility less the chosen one's, in parts per million.
    pub regret_ppm: Option<u32>,
    /// Why the regret is unknown, when it is.
    pub unknown: Option<String>,
}

impl RoutingRegret {
    /// The body a digest is computed over: no identity.
    #[must_use]
    pub fn unsealed(&self) -> Self {
        let mut body = self.clone();
        body.id = RegretId::unsealed();
        body
    }
}

/// `value` of `most`, in thousandths of [`SCALE`].
fn relative(value: u64, most: u64) -> u64 {
    if most == 0 {
        return 0;
    }
    (u128::from(value) * u128::from(SCALE) / u128::from(most)).min(u128::from(SCALE)) as u64
}

/// The regret of choosing `selected` over `alternatives`, unsealed.
#[must_use]
pub fn regret(
    case_id: &str,
    case_version: u32,
    weights: UtilityWeights,
    selected: RouteOutcome,
    alternatives: Vec<RouteOutcome>,
) -> RoutingRegret {
    let outcomes: Vec<RouteOutcome> = std::iter::once(selected).chain(alternatives).collect();
    let dearest = outcomes
        .iter()
        .filter_map(|o| o.cost_micros)
        .max()
        .unwrap_or(0);
    let slowest = outcomes
        .iter()
        .filter_map(|o| o.wall_time_ms)
        .max()
        .unwrap_or(0);
    let cost_weight = u64::from(weights.cost_weight.min(100));
    let latency_weight = u64::from(weights.latency_weight.min(100));
    let routes: Vec<RouteUtility> = outcomes
        .into_iter()
        .map(|outcome| {
            let cost = outcome.cost_micros.map_or(SCALE, |c| relative(c, dearest));
            let latency = outcome.wall_time_ms.map_or(0, |l| relative(l, slowest));
            let utility_ppm = outcome.quality_ppm.map(|q| {
                let q = u128::from(q);
                let kept = u128::from(100 * SCALE - cost_weight * cost);
                let fast = u128::from(100 * SCALE - latency_weight * latency);
                let whole = u128::from(100 * SCALE);
                u32::try_from(q * kept / whole * fast / whole).unwrap_or(u32::MAX)
            });
            RouteUtility {
                outcome,
                utility_ppm,
            }
        })
        .collect();
    let selected = routes[0].outcome.deployment.clone();
    let known: Option<Vec<u32>> = routes.iter().map(|r| r.utility_ppm).collect();
    let (best, regret_ppm, unknown) = match known {
        Some(utilities) => {
            let (index, top) = utilities
                .iter()
                .enumerate()
                .max_by(|(ia, a), (ib, b)| a.cmp(b).then(ib.cmp(ia)))
                .map(|(i, u)| (i, *u))
                .expect("the chosen route is always there");
            (
                Some(routes[index].outcome.deployment.clone()),
                Some(top - utilities[0]),
                None,
            )
        }
        None => (
            None,
            None,
            Some("a route's oracles could not all be decided".to_owned()),
        ),
    };
    RoutingRegret {
        id: RegretId::unsealed(),
        format_version: REGRET_FORMAT_VERSION,
        case_id: case_id.to_owned(),
        case_version,
        weights,
        selected,
        routes,
        best,
        regret_ppm,
        unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(deployment: &str, quality: Option<u32>, cost: Option<u64>) -> RouteOutcome {
        RouteOutcome {
            deployment: deployment.to_owned(),
            run_id: EvalRunId::from_digest(deployment),
            quality_ppm: quality,
            cost_micros: cost,
            wall_time_ms: None,
        }
    }

    const WEIGHTS: UtilityWeights = UtilityWeights {
        cost_weight: 20,
        latency_weight: 0,
    };

    // Regret is the best route's utility less the chosen one's.
    #[test]
    fn regret_is_the_best_routes_utility_less_the_chosen_ones() {
        let r = regret(
            "c",
            1,
            WEIGHTS,
            outcome("chosen", Some(500_000), Some(10)),
            vec![outcome("other", Some(1_000_000), Some(10))],
        );
        // Both are the dearest, so each keeps 80% of its quality.
        assert_eq!(r.routes[0].utility_ppm, Some(400_000));
        assert_eq!(r.routes[1].utility_ppm, Some(800_000));
        assert_eq!(r.best.as_deref(), Some("other"));
        assert_eq!(r.regret_ppm, Some(400_000));
    }

    // A cheaper route of the same quality is better by its cost share, and the
    // chosen route best of all has no regret.
    #[test]
    fn cost_weighs_as_the_router_weighs_it_and_the_best_choice_has_no_regret() {
        let r = regret(
            "c",
            1,
            WEIGHTS,
            outcome("free", Some(1_000_000), Some(0)),
            vec![outcome("dear", Some(1_000_000), Some(100))],
        );
        assert_eq!(r.routes[0].utility_ppm, Some(1_000_000));
        assert_eq!(r.routes[1].utility_ppm, Some(800_000));
        assert_eq!(r.best.as_deref(), Some("free"));
        assert_eq!(r.regret_ppm, Some(0));
    }

    // Unknown is said, never guessed: an undecided oracle leaves no utility
    // and no regret, and an untold cost counts as the dearest.
    #[test]
    fn an_undecided_route_leaves_the_regret_unknown() {
        let r = regret(
            "c",
            1,
            WEIGHTS,
            outcome("chosen", Some(1_000_000), None),
            vec![outcome("other", None, Some(5))],
        );
        assert_eq!(r.routes[0].utility_ppm, Some(800_000));
        assert_eq!(r.regret_ppm, None);
        assert!(r.unknown.is_some());
        assert_eq!(r.best, None);
    }
}
