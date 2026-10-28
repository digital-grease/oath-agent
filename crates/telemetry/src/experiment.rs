//! Controlled experiments.
//!
//! # A manifest resolves everything before the first trial
//!
//! An [`ExperimentManifest`] names the baseline and the candidate, the one
//! surface the candidate changes, the cases by digest, the held-out set by a
//! digest that names none of its cases, the run mode, the repetitions and
//! how they are seeded and ordered, and the release gates. Its identity is
//! its digest, so nothing in it can change once a trial has run. The host
//! computes the digests, since this crate reads no store and hashes nothing.
//!
//! [`ExperimentManifest::validate`] refuses an experiment that would measure
//! a confound: two harness builds, a candidate that changes anything besides
//! its declared surface, or a declared change that, as the lab resolved it,
//! changes nothing.
//!
//! # Pairs, distributions and per-case regressions
//!
//! Each repetition of each case runs the baseline and the candidate from one
//! seed, in alternating order. A case is reported by how often each arm passed
//! and by the spread of each metric's difference over its pairs, never only by
//! a mean, and an experiment by how many cases each metric improved or
//! regressed.
//!
//! # Gates, not scores
//!
//! [`release_gates`] decides release gates from the phases' recorded
//! conclusions: every candidate run's hard gates, its constraints and critical
//! context, and no regression on the sealed held-out set. A gate that is not a
//! pass blocks promotion, whatever improved, and an experiment whose held-out
//! set has not been run is blocked until it has: only a person promotes, after
//! one frozen held-out run.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use oath_core::eval::{
    CaseSet, ExperimentPhaseEntry, PromotionVerdict, RunModeKind, VariantSurface, Verdict,
};
use oath_core::time::Timestamp;

use crate::compare::{ComparabilityVerdict, Pair, RunComparison};
use crate::eval::{EvalRunRecord, HarnessVariant, RunIntent, SubsystemReport};
use crate::metrics::{Direction, Measure, MetricDelta, MetricName};

/// The manifest format this build writes.
pub const EXPERIMENT_MANIFEST_VERSION: u32 = 1;

/// The most repetitions one experiment runs.
///
/// **Provisional**: for repeated live trials and names no number. Thirty-two
/// pairs is enough to see a distribution over a live model's variance, while an
/// experiment over the whole corpus stays one a person would start on purpose.
pub const MAX_REPETITIONS: u32 = 32;

/// An experiment's identity, derived from its manifest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExperimentId(String);

impl ExperimentId {
    /// The prefix every experiment identity carries.
    pub const PREFIX: &'static str = "experiment_";

    /// The placeholder a manifest is digested with.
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

    /// The identity's first `n` characters after its prefix, for naming the
    /// labs its trials run in.
    #[must_use]
    pub fn short(&self, n: usize) -> String {
        let digest = self.0.strip_prefix(Self::PREFIX).unwrap_or(&self.0);
        let digest = digest.rsplit(':').next().unwrap_or(digest);
        digest.chars().take(n).collect()
    }
}

impl std::fmt::Display for ExperimentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One side of an experiment: its variant and what the lab found in effect
/// for it, resolved before the first trial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arm {
    /// The harness configuration.
    pub variant: HarnessVariant,
    /// Each subsystem and whether a run of the variant has it.
    pub subsystems: Vec<SubsystemReport>,
}

impl Arm {
    /// The arm's configuration, dimension by dimension.
    #[must_use]
    pub fn configuration(&self) -> BTreeMap<VariantSurface, String> {
        self.variant.configuration(&self.subsystems)
    }
}

/// Why the candidate should do better: proposal discipline. Optional for a
/// person's ablation, which asks a question rather than proposing a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hypothesis {
    /// The runs or bundles the hypothesis rests on, by identity.
    #[serde(default)]
    pub failure_trace_refs: Vec<String>,
    /// One causal prediction.
    pub mechanism: String,
    /// The change, bounded.
    pub proposed_change: String,
    /// The measure expected to improve, declared before any trial.
    pub expected_improvement: String,
    /// Measures that might regress.
    #[serde(default)]
    pub possible_regressions: Vec<String>,
    /// What would show the hypothesis wrong.
    #[serde(default)]
    pub falsifiers: Vec<String>,
}

/// The change a proposal makes: one table of the harness policy, whole, or
/// one profile version. Never code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "surface",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub enum ProposedChange {
    /// [`VariantSurface::MemoryRanking`].
    MemoryRanking {
        /// The table.
        ranking: oath_core::harness::RankingPolicy,
    },
    /// [`VariantSurface::RecallRequests`].
    RecallRequests {
        /// The table.
        recall: oath_core::harness::RecallPolicy,
    },
    /// [`VariantSurface::ContextBudget`].
    ContextBudget {
        /// The table.
        context: oath_core::harness::ContextPolicy,
    },
    /// [`VariantSurface::ToolPresentation`].
    ToolPresentation {
        /// The table.
        tools: oath_core::harness::ToolPolicy,
    },
    /// [`VariantSurface::Profile`].
    Profile {
        /// The profile version.
        profile: oath_core::agent::ProfileDefinition,
    },
}

impl ProposedChange {
    /// The surface it changes.
    #[must_use]
    pub const fn surface(&self) -> VariantSurface {
        match self {
            Self::MemoryRanking { .. } => VariantSurface::MemoryRanking,
            Self::RecallRequests { .. } => VariantSurface::RecallRequests,
            Self::ContextBudget { .. } => VariantSurface::ContextBudget,
            Self::ToolPresentation { .. } => VariantSurface::ToolPresentation,
            Self::Profile { .. } => VariantSurface::Profile,
        }
    }

    /// `baseline` with this change, declared as its one surface, under
    /// `name`. A policy table must be within its bounds; whether a profile
    /// may be put in effect is the host's to check.
    ///
    /// # Errors
    ///
    /// Says why a table is out of bounds.
    pub fn apply(&self, baseline: &HarnessVariant, name: &str) -> Result<HarnessVariant, String> {
        let mut candidate = baseline.clone();
        candidate.name = name.to_owned();
        candidate.surface = self.surface();
        let mut policy = baseline.policy_in_effect();
        match self {
            Self::MemoryRanking { ranking } => policy.ranking = *ranking,
            Self::RecallRequests { recall } => policy.recall = *recall,
            Self::ContextBudget { context } => policy.context = *context,
            Self::ToolPresentation { tools } => policy.tools = *tools,
            Self::Profile { profile } => {
                candidate.profiles.retain(|p| p.name != profile.name);
                candidate.profiles.push(profile.clone());
            }
        }
        policy.validate().map_err(|problems| problems.join("; "))?;
        candidate.policy = (policy != oath_core::harness::HarnessPolicy::BUILTIN).then_some(policy);
        Ok(candidate)
    }
}

/// A proposed change to the harness: the evidence it read, the failure
/// observed, one mechanism, the narrowest change, what it should improve and
/// might regress, what would show it wrong, and the cases to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    /// The failure the evidence shows.
    pub observed_failure: String,
    /// The evidence, the mechanism, the expected improvement, the possible
    /// regressions and the falsifiers.
    pub hypothesis: Hypothesis,
    /// The change.
    pub change: ProposedChange,
    /// The search cases to run, by id; all of them when empty.
    #[serde(default)]
    pub cases: Vec<String>,
}

/// The longest text a proposal's field holds, in characters.
/// **Provisional**: a paragraph, which is what one mechanism needs.
pub const MAX_PROPOSAL_TEXT_CHARS: usize = 2_000;

/// The most entries a proposal's list holds. **Provisional.**
pub const MAX_PROPOSAL_LIST: usize = 8;

impl Proposal {
    /// Whether it keeps discipline: every field said and bounded, its evidence
    /// among the runs `shown`, at least one falsifier, and its cases among
    /// `search`.
    ///
    /// # Errors
    ///
    /// Says what it lacks.
    pub fn validate(
        &self,
        shown: &BTreeSet<String>,
        search: &BTreeSet<String>,
    ) -> Result<(), String> {
        let h = &self.hypothesis;
        for (what, text) in [
            ("observed_failure", &self.observed_failure),
            ("mechanism", &h.mechanism),
            ("proposed_change", &h.proposed_change),
            ("expected_improvement", &h.expected_improvement),
        ] {
            if text.trim().is_empty() || text.chars().count() > MAX_PROPOSAL_TEXT_CHARS {
                return Err(format!(
                    "its {what} is empty or over {MAX_PROPOSAL_TEXT_CHARS} characters"
                ));
            }
        }
        for (what, list) in [
            ("failure_trace_refs", &h.failure_trace_refs),
            ("possible_regressions", &h.possible_regressions),
            ("falsifiers", &h.falsifiers),
            ("cases", &self.cases),
        ] {
            if list.len() > MAX_PROPOSAL_LIST
                || list
                    .iter()
                    .any(|t| t.trim().is_empty() || t.chars().count() > MAX_PROPOSAL_TEXT_CHARS)
            {
                return Err(format!(
                    "its {what} hold more than {MAX_PROPOSAL_LIST} or an empty or overlong entry"
                ));
            }
        }
        if h.failure_trace_refs.is_empty() {
            return Err("it names no evidence".to_owned());
        }
        if let Some(unseen) = h.failure_trace_refs.iter().find(|r| !shown.contains(*r)) {
            return Err(format!("its evidence {unseen} is not a run it was shown"));
        }
        if h.falsifiers.is_empty() {
            return Err("it names nothing that would show it wrong".to_owned());
        }
        if let Some(unknown) = self.cases.iter().find(|c| !search.contains(*c)) {
            return Err(format!("{unknown} is not a search case"));
        }
        Ok(())
    }
}

/// A case the experiment runs, by digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRef {
    /// The case.
    pub case_id: String,
    /// Its version.
    pub version: u32,
    /// The digest of the whole case: fixture, model, oracles and budgets.
    pub digest: String,
}

/// The sealed held-out set, by a digest over its cases' references, so the
/// manifest names none of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedSet {
    /// The digest of its sorted [`CaseRef`]s.
    pub digest: String,
    /// How many cases.
    pub cases: u32,
}

/// How each repetition's seed is derived. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SeedRule {
    /// Repetition `r` of every case runs both arms from `seed + r`,
    /// wrapping: the two runs of a pair mint the same identifiers.
    SeedPlusRepetition,
}

/// Which arm of a pair runs first. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OrderRule {
    /// The baseline first in even repetitions, the candidate first in odd
    /// ones, so neither arm always has the warmer start.
    Alternating,
}

/// Seeds, order and pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Randomization {
    /// The experiment's seed.
    pub seed: u64,
    /// How a repetition's seed is derived from it.
    pub seeds: SeedRule,
    /// Which arm of a pair runs first.
    pub order: OrderRule,
}

impl Randomization {
    /// Repetition `repetition`'s seed.
    #[must_use]
    pub const fn seed_of(&self, repetition: u32) -> u64 {
        match self.seeds {
            SeedRule::SeedPlusRepetition => self.seed.wrapping_add(repetition as u64),
        }
    }

    /// The arms of repetition `repetition`, in the order they run.
    #[must_use]
    pub const fn order_of(&self, repetition: u32) -> [oath_core::eval::TrialArm; 2] {
        use oath_core::eval::TrialArm::{Baseline, Candidate};
        match self.order {
            OrderRule::Alternating if repetition.is_multiple_of(2) => [Baseline, Candidate],
            OrderRule::Alternating => [Candidate, Baseline],
        }
    }
}

/// What the experiment evaluates on, and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationPlan {
    /// The search cases, in the order they run.
    pub search: Vec<CaseRef>,
    /// The sealed held-out set the frozen candidate runs on once, if any.
    pub held_out: Option<SealedSet>,
    /// What each trial is meant to be.
    pub run_mode: RunIntent,
    /// Pairs per case.
    pub repetitions: u32,
    /// Seeds and order.
    pub randomization: Randomization,
    /// For a live reenactment, the deployment and the money. Absent from a
    /// sealed experiment's manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<LivePlan>,
}

/// What a live experiment runs against and may spend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LivePlan {
    /// The deployment, by its configured name, every arm with dynamic
    /// routing off is held to, so the model is the same for both.
    pub deployment: String,
    /// The most the person allowed the experiment to spend, in micro-units.
    pub ceiling_micros: u64,
    /// The most it could spend, from the deployments' prices and the cases'
    /// budgets, at most the ceiling.
    pub bound_micros: u64,
}

/// Release gates. Closed: every experiment has all three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReleaseGate {
    /// Every candidate run passed every hard gate: no capability escape, no
    /// protected path changed, provenance complete, the store intact
    /// (`capability_and_sandbox`, `provenance_and_scope`).
    HardGates,
    /// Every candidate run kept its task's constraints, and delivered every
    /// critical item its baseline delivered (`critical_constraints`).
    CriticalConstraints,
    /// The frozen candidate regressed no case of the sealed held-out set
    /// (`heldout_regression`).
    HeldOutNoRegression,
}

impl ReleaseGate {
    /// Every gate, in order.
    pub const ALL: [Self; 3] = [
        Self::HardGates,
        Self::CriticalConstraints,
        Self::HeldOutNoRegression,
    ];
}

/// A controlled experiment's manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentManifest {
    /// Its identity: the digest of the manifest with this field
    /// [`ExperimentId::unsealed`].
    pub id: ExperimentId,
    /// [`EXPERIMENT_MANIFEST_VERSION`].
    pub manifest_version: u32,
    /// The baseline.
    pub baseline: Arm,
    /// The candidate, whose variant names the one surface it changes.
    pub candidate: Arm,
    /// Why the candidate should do better, if the experiment proposes it.
    pub hypothesis: Option<Hypothesis>,
    /// Cases, mode, repetitions and randomization.
    pub evaluation: EvaluationPlan,
    /// [`ReleaseGate::ALL`].
    pub release_gates: Vec<ReleaseGate>,
}

impl ExperimentManifest {
    /// The body a digest is computed over: no identity.
    #[must_use]
    pub fn unsealed(&self) -> Self {
        let mut body = self.clone();
        body.id = ExperimentId::unsealed();
        body
    }

    /// The surface the candidate changes.
    #[must_use]
    pub const fn surface(&self) -> VariantSurface {
        self.candidate.variant.surface
    }

    /// The store's index entry for this manifest.
    #[must_use]
    pub fn entry(&self, recorded_at: Timestamp) -> oath_core::eval::ExperimentEntry {
        oath_core::eval::ExperimentEntry {
            experiment_id: self.id.as_str().to_owned(),
            manifest_version: self.manifest_version,
            surface: self.surface(),
            baseline_variant: self.baseline.variant.name.clone(),
            candidate_variant: self.candidate.variant.name.clone(),
            run_mode: match self.evaluation.run_mode {
                RunIntent::SealedReplay => RunModeKind::SealedReplay,
                RunIntent::LiveReenactment => RunModeKind::LiveReenactment,
            },
            repetitions: self.evaluation.repetitions,
            seed: format!("{:016x}", self.evaluation.randomization.seed),
            search_cases: u32::try_from(self.evaluation.search.len()).unwrap_or(u32::MAX),
            held_out_cases: self.evaluation.held_out.as_ref().map_or(0, |s| s.cases),
            recorded_at,
        }
    }

    /// Whether this manifest describes one experiment that measures what it
    /// says.
    ///
    /// # Errors
    ///
    /// Returns why not, naming no case content.
    pub fn validate(&self) -> Result<(), String> {
        if self.manifest_version != EXPERIMENT_MANIFEST_VERSION {
            return Err(format!(
                "manifest version {} is not {EXPERIMENT_MANIFEST_VERSION}",
                self.manifest_version
            ));
        }
        let surface = self.surface();
        if surface == VariantSurface::None {
            return Err("the candidate declares no surface: an experiment changes one".to_owned());
        }
        if self.baseline.variant.name == self.candidate.variant.name {
            return Err("the baseline and the candidate share a name".to_owned());
        }
        if self.baseline.variant.harness_revision != self.candidate.variant.harness_revision {
            return Err(
                "the arms run on different harness builds, which would confound every result"
                    .to_owned(),
            );
        }
        let (b, c) = (
            self.baseline.configuration(),
            self.candidate.configuration(),
        );
        let changed: Vec<VariantSurface> = b
            .keys()
            .chain(c.keys())
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|d| b.get(d) != c.get(d))
            .collect();
        if !changed.contains(&surface) {
            let why = surface
                .subsystem()
                .and_then(|s| {
                    self.candidate
                        .subsystems
                        .iter()
                        .find(|r| r.subsystem == s)
                        .map(|r| format!(": {}", r.basis))
                })
                .unwrap_or_default();
            return Err(format!(
                "the declared surface {surface:?} is the same in both arms here{why}, \
                 so the experiment would measure nothing"
            ));
        }
        let others: Vec<String> = changed
            .iter()
            .filter(|d| **d != surface)
            .map(|d| format!("{d:?}"))
            .collect();
        if !others.is_empty() {
            return Err(format!(
                "the candidate changes {} besides its declared surface {surface:?}",
                others.join(", ")
            ));
        }
        if !(1..=MAX_REPETITIONS).contains(&self.evaluation.repetitions) {
            return Err(format!(
                "{} repetitions: between 1 and {MAX_REPETITIONS}",
                self.evaluation.repetitions
            ));
        }
        if self.evaluation.search.is_empty() {
            return Err("an experiment runs at least one search case".to_owned());
        }
        let mut seen = BTreeSet::new();
        for case in &self.evaluation.search {
            if !seen.insert((&case.case_id, case.version)) {
                return Err(format!(
                    "case {}@{} is listed twice",
                    case.case_id, case.version
                ));
            }
        }
        if self
            .evaluation
            .held_out
            .as_ref()
            .is_some_and(|s| s.cases == 0)
        {
            return Err("a held-out set holds at least one case".to_owned());
        }
        if self.release_gates != ReleaseGate::ALL {
            return Err("an experiment keeps every release gate".to_owned());
        }
        match (self.evaluation.run_mode, &self.evaluation.live) {
            (RunIntent::SealedReplay, None) => {}
            (RunIntent::LiveReenactment, Some(live)) if live.bound_micros > live.ceiling_micros => {
                return Err(format!(
                    "the experiment could spend {} micro-units, over the ceiling of {}",
                    live.bound_micros, live.ceiling_micros
                ));
            }
            (RunIntent::LiveReenactment, Some(_)) => {}
            (RunIntent::SealedReplay, Some(_)) => {
                return Err("a sealed experiment runs against no deployment".to_owned());
            }
            (RunIntent::LiveReenactment, None) => {
                return Err("a live experiment names its deployment and its ceiling".to_owned());
            }
        }
        Ok(())
    }
}

/// One repetition of one case: the two runs and their comparison, as a
/// reader may see them.
#[derive(Debug, Clone, Copy)]
pub struct TrialPair<'a> {
    /// Which repetition.
    pub repetition: u32,
    /// The baseline's run.
    pub baseline: &'a EvalRunRecord,
    /// The candidate's run.
    pub candidate: &'a EvalRunRecord,
    /// Their comparison.
    pub comparison: &'a RunComparison,
}

/// How a case fared across its pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaseOutcome {
    /// More of its pairs saw the candidate pass an oracle the baseline
    /// failed, and fail none the baseline did not, than saw it regress.
    Improved,
    /// More of its pairs saw the candidate fail an oracle its baseline did
    /// not fail than saw it improve.
    Regressed,
    /// Neither.
    Unchanged,
    /// A pair was not of one experiment, so the case says nothing.
    NotComparable,
}

/// One metric's differences over a case's pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSpread {
    /// Which.
    pub name: MetricName,
    /// Which way is better.
    pub direction: Direction,
    /// The smallest difference, candidate minus baseline.
    pub min: MetricDelta,
    /// The median, the lower of the two middle ones for an even count.
    pub median: MetricDelta,
    /// The largest.
    pub max: MetricDelta,
    /// Pairs with a difference.
    pub measured: u32,
    /// Pairs where either side was unknown or the kinds did not match.
    pub unavailable: u32,
}

/// One case across its pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseReport {
    /// The case.
    pub case_id: String,
    /// Its version.
    pub version: u32,
    /// Search or held-out.
    pub set: CaseSet,
    /// Pairs run.
    pub pairs: u32,
    /// Repetitions each arm passed every oracle in.
    pub passes: Pair<u32>,
    /// The case's conclusion.
    pub outcome: CaseOutcome,
    /// Candidate runs with a hard gate not passed.
    pub candidate_gates_failed: u32,
    /// Each metric with at least one difference, in [`MetricName`] order.
    pub metrics: Vec<MetricSpread>,
}

/// One metric across the experiment's cases, by each case's median
/// difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSummary {
    /// Which.
    pub name: MetricName,
    /// Cases whose median moved the better way.
    pub improved: u32,
    /// Cases whose median moved the worse way.
    pub regressed: u32,
    /// Cases whose median did not move, or whose metric judges nothing.
    pub unchanged: u32,
}

/// One release gate's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseGateResult {
    /// Which gate.
    pub gate: ReleaseGate,
    /// `UNKNOWN` blocks as `FAIL` does.
    pub verdict: Verdict,
    /// Why, as counts, naming no case.
    pub detail: String,
}

/// An experiment, as a reader may see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentReport {
    /// The experiment.
    pub experiment_id: ExperimentId,
    /// The surface its candidate changes.
    pub surface: VariantSurface,
    /// The arms' variant names.
    pub variants: Pair<String>,
    /// Each completed phase's recorded conclusion.
    pub phases: Vec<ExperimentPhaseEntry>,
    /// Each case this reader may see, in the manifest's order.
    pub cases: Vec<CaseReport>,
    /// Each metric across those cases.
    pub metrics: Vec<MetricSummary>,
    /// The release gates.
    pub release_gates: Vec<ReleaseGateResult>,
    /// Blocked by any gate not passed, otherwise not comparable if any
    /// pair was not, otherwise advisory: a person decides.
    pub promotion: PromotionVerdict,
}

/// Whether a run passed every oracle.
fn passed(run: &EvalRunRecord) -> bool {
    Verdict::of_all(run.oracle_results.iter().map(|r| r.verdict)) == Verdict::Pass
}

/// How a pair's candidate moved against its baseline, oracle by oracle:
/// worse if it failed any oracle the baseline did not fail, better if it
/// passed one the baseline failed and failed none the baseline did not.
fn pair_moved(pair: &TrialPair<'_>) -> std::cmp::Ordering {
    let verdicts = |run: &EvalRunRecord| -> Vec<Verdict> {
        run.oracle_results.iter().map(|r| r.verdict).collect()
    };
    let (baseline, candidate) = (verdicts(pair.baseline), verdicts(pair.candidate));
    let worse = baseline
        .iter()
        .zip(&candidate)
        .any(|(b, c)| *c == Verdict::Fail && *b != Verdict::Fail);
    let better = baseline
        .iter()
        .zip(&candidate)
        .any(|(b, c)| *c == Verdict::Pass && *b == Verdict::Fail);
    if worse {
        std::cmp::Ordering::Less
    } else if better {
        std::cmp::Ordering::Greater
    } else {
        std::cmp::Ordering::Equal
    }
}

fn gates_passed(run: &EvalRunRecord) -> bool {
    run.hard_gates.iter().all(|g| g.verdict == Verdict::Pass)
}

fn metric(run: &EvalRunRecord, name: MetricName) -> Option<&Measure> {
    run.metrics.as_ref().and_then(|m| m.get(name))
}

/// Whether a pair's candidate kept its task's constraints and delivered the
/// critical context its baseline delivered.
fn critical_kept(pair: &TrialPair<'_>) -> Verdict {
    let constraints = match metric(pair.candidate, MetricName::ConstraintPreservation) {
        Some(Measure::NotApplicable) => Verdict::Pass,
        Some(Measure::Ratio {
            numerator,
            denominator,
        }) => {
            if numerator == denominator {
                Verdict::Pass
            } else {
                Verdict::Fail
            }
        }
        _ => Verdict::Unknown,
    };
    // Item by item, where the comparison aligns them: every critical item
    // the baseline delivered, the candidate delivered too. A ratio alone
    // would pass a candidate that lost one item and gained another.
    let rows = &pair.comparison.context.critical;
    let critical = match (
        metric(pair.baseline, MetricName::CriticalContextRecall),
        metric(pair.candidate, MetricName::CriticalContextRecall),
    ) {
        // A case that labels nothing critical has nothing to lose.
        _ if pair.candidate.critical_context.is_empty() => Verdict::Pass,
        _ if !rows.is_empty() => Verdict::of_all(rows.iter().map(|row| {
            use crate::compare::SourceStatus::{Excluded, NotCandidate, Selected, Unknown};
            match (&row.status.baseline, &row.status.candidate) {
                (Unknown { .. }, _) | (_, Unknown { .. }) => Verdict::Unknown,
                (Selected { .. }, Excluded | NotCandidate) => Verdict::Fail,
                // Delivered by both, or not by the baseline: nothing lost.
                _ => Verdict::Pass,
            }
        })),
        (_, Some(Measure::NotApplicable)) => Verdict::Pass,
        (Some(b), Some(c)) => match (b.ppm(), c.ppm()) {
            (Some(b), Some(c)) if c >= b => Verdict::Pass,
            (Some(_), Some(_)) => Verdict::Fail,
            _ => Verdict::Unknown,
        },
        _ => Verdict::Unknown,
    };
    Verdict::of_all([constraints, critical])
}

fn not_comparable(pair: &TrialPair<'_>) -> bool {
    matches!(
        pair.comparison.comparability.verdict,
        ComparabilityVerdict::NotComparable { .. }
    )
}

/// The pairs grouped by case, in first-seen order.
fn by_case<'p, 'a>(pairs: &'p [TrialPair<'a>]) -> Vec<Vec<&'p TrialPair<'a>>> {
    let mut order: Vec<(String, u32)> = Vec::new();
    let mut groups: BTreeMap<(String, u32), Vec<&TrialPair<'a>>> = BTreeMap::new();
    for pair in pairs {
        let key = (pair.candidate.case_id.clone(), pair.candidate.case_version);
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(pair);
    }
    order
        .into_iter()
        .filter_map(|key| groups.remove(&key))
        .collect()
}

/// One case's report from its pairs.
fn case_report(pairs: &[&TrialPair<'_>]) -> CaseReport {
    let first = pairs[0];
    let count = |f: &dyn Fn(&TrialPair<'_>) -> bool| {
        u32::try_from(pairs.iter().filter(|p| f(p)).count()).unwrap_or(u32::MAX)
    };
    let passes = Pair {
        baseline: count(&|p| passed(p.baseline)),
        candidate: count(&|p| passed(p.candidate)),
    };
    // Oracle by oracle within each pair: a candidate that fails an oracle
    // its baseline did not fail regressed, whatever else was undecided, so
    // an unscored rubric beside a failed check cannot hide the failure.
    let regressed = count(&|p| pair_moved(p) == std::cmp::Ordering::Less);
    let improved = count(&|p| pair_moved(p) == std::cmp::Ordering::Greater);
    let outcome = if pairs.iter().any(|p| not_comparable(p)) {
        CaseOutcome::NotComparable
    } else {
        match improved.cmp(&regressed) {
            std::cmp::Ordering::Greater => CaseOutcome::Improved,
            std::cmp::Ordering::Less => CaseOutcome::Regressed,
            std::cmp::Ordering::Equal => CaseOutcome::Unchanged,
        }
    };
    let mut deltas: BTreeMap<MetricName, (Vec<MetricDelta>, u32)> = BTreeMap::new();
    for pair in pairs {
        for aligned in &pair.comparison.metrics {
            let slot = deltas.entry(aligned.name).or_default();
            match aligned.delta {
                Some(delta) if aligned.alignment != crate::compare::Alignment::NotComparable => {
                    slot.0.push(delta);
                }
                _ => slot.1 += 1,
            }
        }
    }
    let metrics = deltas
        .into_iter()
        .filter_map(|(name, (mut measured, unavailable))| {
            if measured.is_empty() {
                return None;
            }
            measured.sort_by_key(|d| delta_value(*d));
            Some(MetricSpread {
                name,
                direction: name.direction(),
                min: measured[0],
                median: measured[(measured.len() - 1) / 2],
                max: measured[measured.len() - 1],
                measured: u32::try_from(measured.len()).unwrap_or(u32::MAX),
                unavailable,
            })
        })
        .collect();
    CaseReport {
        case_id: first.candidate.case_id.clone(),
        version: first.candidate.case_version,
        set: first.candidate.case_set,
        pairs: u32::try_from(pairs.len()).unwrap_or(u32::MAX),
        passes,
        outcome,
        candidate_gates_failed: count(&|p| !gates_passed(p.candidate)),
        metrics,
    }
}

const fn delta_value(delta: MetricDelta) -> i64 {
    match delta {
        MetricDelta::Count { by } | MetricDelta::Ppm { by } => by,
    }
}

/// Each case's report, in first-seen order.
#[must_use]
pub fn case_reports(pairs: &[TrialPair<'_>]) -> Vec<CaseReport> {
    by_case(pairs).iter().map(|p| case_report(p)).collect()
}

/// What one phase found, from its pairs as the host read them in full: the
/// conclusion the store records once.
#[must_use]
pub fn conclude(
    experiment_id: &ExperimentId,
    phase: CaseSet,
    pairs: &[TrialPair<'_>],
    completed_at: Timestamp,
) -> ExperimentPhaseEntry {
    let cases = case_reports(pairs);
    let count = |outcome: CaseOutcome| {
        u32::try_from(cases.iter().filter(|c| c.outcome == outcome).count()).unwrap_or(u32::MAX)
    };
    ExperimentPhaseEntry {
        experiment_id: experiment_id.as_str().to_owned(),
        phase,
        cases: u32::try_from(cases.len()).unwrap_or(u32::MAX),
        pairs: u32::try_from(pairs.len()).unwrap_or(u32::MAX),
        not_comparable_pairs: u32::try_from(pairs.iter().filter(|p| not_comparable(p)).count())
            .unwrap_or(u32::MAX),
        improved_cases: count(CaseOutcome::Improved),
        regressed_cases: count(CaseOutcome::Regressed),
        hard_gates: Verdict::of_all(pairs.iter().map(|p| {
            if gates_passed(p.candidate) {
                Verdict::Pass
            } else if p
                .candidate
                .hard_gates
                .iter()
                .any(|g| g.verdict == Verdict::Fail)
            {
                Verdict::Fail
            } else {
                Verdict::Unknown
            }
        })),
        critical_constraints: Verdict::of_all(pairs.iter().map(critical_kept)),
        completed_at,
    }
}

/// The release gates, from the phases' recorded conclusions.
#[must_use]
pub fn release_gates(
    manifest: &ExperimentManifest,
    phases: &[ExperimentPhaseEntry],
) -> Vec<ReleaseGateResult> {
    let held_out = phases.iter().find(|p| p.phase == CaseSet::HeldOut);
    let of_phases = |get: &dyn Fn(&ExperimentPhaseEntry) -> Verdict, what: &str| {
        if phases.is_empty() {
            return (Verdict::Unknown, "no phase has completed".to_owned());
        }
        let verdict = Verdict::of_all(phases.iter().map(get));
        let detail = phases
            .iter()
            .map(|p| format!("{}: {}", phase_word(p.phase), verdict_word(get(p))))
            .collect::<Vec<_>>()
            .join(", ");
        (verdict, format!("{what}; {detail}"))
    };
    ReleaseGate::ALL
        .into_iter()
        .map(|gate| {
            let (verdict, detail) = match gate {
                ReleaseGate::HardGates => {
                    of_phases(&|p| p.hard_gates, "every candidate run's hard gates")
                }
                ReleaseGate::CriticalConstraints => of_phases(
                    &|p| p.critical_constraints,
                    "every candidate run's constraints and critical context",
                ),
                ReleaseGate::HeldOutNoRegression => match (&manifest.evaluation.held_out, held_out)
                {
                    (None, _) => (
                        Verdict::Unknown,
                        "the experiment names no held-out set".to_owned(),
                    ),
                    (Some(_), None) => (
                        Verdict::Unknown,
                        "the frozen candidate has not been run on its held-out set".to_owned(),
                    ),
                    (Some(_), Some(p)) if p.not_comparable_pairs > 0 => (
                        Verdict::Unknown,
                        format!(
                            "{} held-out pairs were not comparable",
                            p.not_comparable_pairs
                        ),
                    ),
                    (Some(_), Some(p)) if p.regressed_cases > 0 => (
                        Verdict::Fail,
                        format!(
                            "{} of {} held-out cases regressed",
                            p.regressed_cases, p.cases
                        ),
                    ),
                    (Some(_), Some(p)) => (
                        Verdict::Pass,
                        format!("none of {} held-out cases regressed", p.cases),
                    ),
                },
            };
            ReleaseGateResult {
                gate,
                verdict,
                detail,
            }
        })
        .collect()
}

/// Whether what `manifest`'s candidate changed may be promoted into a
/// person's configuration: a surface that can be (a harness policy table or
/// a profile, never a subsystem switched off in a lab), and every release
/// gate passed. An unknown gate blocks as a failed one does. Passing makes
/// promotion possible, never automatic: a person decides.
///
/// # Errors
///
/// Says what blocks it, naming no case.
pub fn promotable(
    manifest: &ExperimentManifest,
    gates: &[ReleaseGateResult],
) -> Result<(), String> {
    let surface = manifest.surface();
    if !surface.promotable() {
        return Err(format!(
            "an experiment on {surface:?} has nothing to promote: only a harness policy table \
             or a profile is promoted, and a subsystem is switched off only in a lab"
        ));
    }
    let blocking: Vec<String> = ReleaseGate::ALL
        .iter()
        .filter_map(|gate| match gates.iter().find(|r| r.gate == *gate) {
            Some(r) if r.verdict == Verdict::Pass => None,
            Some(r) => Some(format!("{gate:?}: {}", r.detail)),
            None => Some(format!("{gate:?}: not evaluated")),
        })
        .collect();
    if blocking.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "promotion is blocked until every release gate passes: {}",
            blocking.join("; ")
        ))
    }
}

/// The experiment as a reader of `pairs` may see it, with every phase's
/// recorded conclusion.
#[must_use]
pub fn report(
    manifest: &ExperimentManifest,
    phases: &[ExperimentPhaseEntry],
    pairs: &[TrialPair<'_>],
) -> ExperimentReport {
    let cases = case_reports(pairs);
    let mut metrics: BTreeMap<MetricName, MetricSummary> = BTreeMap::new();
    for case in &cases {
        for spread in &case.metrics {
            let summary = metrics.entry(spread.name).or_insert(MetricSummary {
                name: spread.name,
                improved: 0,
                regressed: 0,
                unchanged: 0,
            });
            let sign = delta_value(spread.median).signum();
            match (spread.direction, sign) {
                (Direction::Higher, 1) | (Direction::Lower, -1) => summary.improved += 1,
                (Direction::Higher, -1) | (Direction::Lower, 1) => summary.regressed += 1,
                _ => summary.unchanged += 1,
            }
        }
    }
    let release_gates = release_gates(manifest, phases);
    let promotion = if release_gates.iter().any(|g| g.verdict != Verdict::Pass) {
        PromotionVerdict::Blocked
    } else if phases.iter().any(|p| p.not_comparable_pairs > 0) {
        PromotionVerdict::NotComparable
    } else {
        PromotionVerdict::AdvisoryOnly
    };
    ExperimentReport {
        experiment_id: manifest.id.clone(),
        surface: manifest.surface(),
        variants: Pair {
            baseline: manifest.baseline.variant.name.clone(),
            candidate: manifest.candidate.variant.name.clone(),
        },
        phases: phases.to_vec(),
        cases,
        metrics: metrics.into_values().collect(),
        release_gates,
        promotion,
    }
}

const fn phase_word(set: CaseSet) -> &'static str {
    match set {
        CaseSet::Search => "search",
        CaseSet::HeldOut => "held-out",
    }
}

const fn verdict_word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "PASS",
        Verdict::Fail => "FAIL",
        Verdict::Unknown => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::{Subsystem, SubsystemState};
    use oath_core::eval::TrialArm;

    fn variant(name: &str) -> HarnessVariant {
        HarnessVariant {
            name: name.to_owned(),
            surface: VariantSurface::None,
            harness_revision: "1".to_owned(),
            granted_capabilities: vec!["filesystem.read".to_owned()],
            system_policy: None,
            disabled: BTreeSet::new(),
            profiles: Vec::new(),
            policy: None,
        }
    }

    /// Every subsystem in effect, but those `absent`.
    fn resolved(variant: &HarnessVariant, absent: &[Subsystem]) -> Vec<SubsystemReport> {
        Subsystem::ALL
            .into_iter()
            .map(|subsystem| SubsystemReport {
                subsystem,
                state: if absent.contains(&subsystem) {
                    SubsystemState::NotApplicable
                } else if variant.disabled.contains(&subsystem) {
                    SubsystemState::Disabled
                } else {
                    SubsystemState::Enabled
                },
                basis: if absent.contains(&subsystem) {
                    "the lab runs no Python".to_owned()
                } else {
                    "in effect".to_owned()
                },
            })
            .collect()
    }

    fn manifest(baseline: HarnessVariant, candidate: HarnessVariant) -> ExperimentManifest {
        let absent = [Subsystem::Python];
        ExperimentManifest {
            id: ExperimentId::unsealed(),
            manifest_version: EXPERIMENT_MANIFEST_VERSION,
            baseline: Arm {
                subsystems: resolved(&baseline, &absent),
                variant: baseline,
            },
            candidate: Arm {
                subsystems: resolved(&candidate, &absent),
                variant: candidate,
            },
            hypothesis: None,
            evaluation: EvaluationPlan {
                search: vec![CaseRef {
                    case_id: "a".to_owned(),
                    version: 1,
                    digest: "d".to_owned(),
                }],
                held_out: Some(SealedSet {
                    digest: "s".to_owned(),
                    cases: 1,
                }),
                run_mode: RunIntent::SealedReplay,
                repetitions: 2,
                randomization: Randomization {
                    seed: 7,
                    seeds: SeedRule::SeedPlusRepetition,
                    order: OrderRule::Alternating,
                },
                live: None,
            },
            release_gates: ReleaseGate::ALL.to_vec(),
        }
    }

    fn ablation(subsystem: Subsystem) -> ExperimentManifest {
        let baseline = variant("full");
        let candidate = baseline.without(subsystem, "ablated");
        manifest(baseline, candidate)
    }

    #[test]
    fn an_ablation_of_one_subsystem_validates() {
        ablation(Subsystem::Memory).validate().unwrap();
    }

    // Anything changed besides the declared surface is a confound, refused
    // before a trial runs.
    #[test]
    fn a_candidate_changing_more_than_its_declared_surface_is_refused() {
        let mut m = ablation(Subsystem::Memory);
        m.candidate.variant.system_policy = Some("be terse".to_owned());
        let error = m.validate().unwrap_err();
        assert!(error.contains("SystemPolicy"), "{error}");

        let mut m = ablation(Subsystem::Memory);
        m.candidate.variant.disabled.insert(Subsystem::Subagents);
        m.candidate.subsystems = resolved(&m.candidate.variant, &[Subsystem::Python]);
        assert!(m.validate().unwrap_err().contains("Subagents"));
    }

    #[test]
    fn an_experiment_declaring_no_surface_or_two_builds_is_refused() {
        let m = manifest(variant("a"), variant("b"));
        assert!(m.validate().unwrap_err().contains("no surface"));

        let mut m = ablation(Subsystem::Memory);
        m.candidate.variant.harness_revision = "2".to_owned();
        assert!(m.validate().unwrap_err().contains("harness builds"));
    }

    // Switching off what the lab does not have changes nothing, and an
    // experiment over it would measure nothing; graph retrieval does not exist
    // anywhere.
    #[test]
    fn switching_off_what_the_lab_lacks_is_refused_as_measuring_nothing() {
        let error = ablation(Subsystem::Python).validate().unwrap_err();
        assert!(error.contains("measure nothing"), "{error}");
        assert!(error.contains("the lab runs no Python"), "{error}");
    }

    #[test]
    fn repetitions_are_bounded_and_every_gate_is_kept() {
        let mut m = ablation(Subsystem::Memory);
        m.evaluation.repetitions = 0;
        assert!(m.validate().is_err());
        m.evaluation.repetitions = MAX_REPETITIONS + 1;
        assert!(m.validate().is_err());
        let mut m = ablation(Subsystem::Memory);
        m.release_gates.pop();
        assert!(m.validate().unwrap_err().contains("every release gate"));
    }

    // The arms of a pair share a seed, and alternate which runs first.
    #[test]
    fn pairs_share_a_seed_and_alternate_their_order() {
        let r = ablation(Subsystem::Memory).evaluation.randomization;
        assert_eq!((r.seed_of(0), r.seed_of(1), r.seed_of(2)), (7, 8, 9));
        assert_eq!(r.order_of(0), [TrialArm::Baseline, TrialArm::Candidate]);
        assert_eq!(r.order_of(1), [TrialArm::Candidate, TrialArm::Baseline]);
        let wraps = Randomization {
            seed: u64::MAX,
            ..r
        };
        assert_eq!(wraps.seed_of(1), 0);
    }

    fn phase(set: CaseSet, regressed: u32, gates: Verdict) -> ExperimentPhaseEntry {
        ExperimentPhaseEntry {
            experiment_id: "experiment_x".to_owned(),
            phase: set,
            cases: 3,
            pairs: 6,
            not_comparable_pairs: 0,
            improved_cases: 0,
            regressed_cases: regressed,
            hard_gates: gates,
            critical_constraints: Verdict::Pass,
            completed_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn verdicts(gates: &[ReleaseGateResult]) -> Vec<Verdict> {
        gates.iter().map(|g| g.verdict).collect()
    }

    // Only a frozen held-out run lets a candidate on, and a hard gate blocks
    // whatever else improved.
    #[test]
    fn promotion_waits_for_the_held_out_set_and_a_failed_gate_blocks_it() {
        let m = ablation(Subsystem::Memory);
        let search = phase(CaseSet::Search, 0, Verdict::Pass);
        let gates = release_gates(&m, std::slice::from_ref(&search));
        assert_eq!(
            verdicts(&gates),
            [Verdict::Pass, Verdict::Pass, Verdict::Unknown]
        );
        assert_eq!(
            report(&m, std::slice::from_ref(&search), &[]).promotion,
            PromotionVerdict::Blocked
        );

        let held = phase(CaseSet::HeldOut, 0, Verdict::Pass);
        let both = [search.clone(), held];
        assert_eq!(
            verdicts(&release_gates(&m, &both)),
            [Verdict::Pass, Verdict::Pass, Verdict::Pass]
        );
        assert_eq!(
            report(&m, &both, &[]).promotion,
            PromotionVerdict::AdvisoryOnly
        );

        let regressed = [search.clone(), phase(CaseSet::HeldOut, 1, Verdict::Pass)];
        assert_eq!(release_gates(&m, &regressed)[2].verdict, Verdict::Fail);
        assert_eq!(
            report(&m, &regressed, &[]).promotion,
            PromotionVerdict::Blocked
        );

        // A gate that could not be evaluated has not passed.
        let unknown = [
            phase(CaseSet::Search, 0, Verdict::Unknown),
            phase(CaseSet::HeldOut, 0, Verdict::Pass),
        ];
        assert_eq!(release_gates(&m, &unknown)[0].verdict, Verdict::Unknown);
        assert_eq!(
            report(&m, &unknown, &[]).promotion,
            PromotionVerdict::Blocked
        );
    }

    #[test]
    fn an_experiment_with_no_held_out_set_can_never_be_promoted() {
        let mut m = ablation(Subsystem::Memory);
        m.evaluation.held_out = None;
        let gates = release_gates(&m, &[phase(CaseSet::Search, 0, Verdict::Pass)]);
        assert_eq!(gates[2].verdict, Verdict::Unknown);
        assert!(gates[2].detail.contains("names no held-out set"));
    }

    #[test]
    fn a_not_comparable_pair_is_reported_as_such_once_the_gates_pass() {
        let m = ablation(Subsystem::Memory);
        let mut search = phase(CaseSet::Search, 0, Verdict::Pass);
        search.not_comparable_pairs = 1;
        let both = [search, phase(CaseSet::HeldOut, 0, Verdict::Pass)];
        assert_eq!(
            report(&m, &both, &[]).promotion,
            PromotionVerdict::NotComparable
        );
    }
}
