//! Running a controlled experiment.
//!
//! # Every trial in a lab of its own
//!
//! Each repetition of each case runs the baseline and the candidate, each in
//! a new lab under the evaluation directory, from the same seed and a clock
//! started afresh. Nothing one trial did can reach another: not its
//! memories, which a project keeps across sessions, nor its ledger, nor the
//! identifiers it minted. The two runs of a pair differ in their variant
//! and in nothing else the lab controls, which is what the design asks.
//!
//! # The manifest first
//!
//! [`Experiments::plan`] resolves every input, each arm's subsystems as its
//! lab would have them included, and seals the manifest by its digest.
//! [`Experiments::run`] keeps it before the first trial and refuses one
//! already kept, then runs the search set and records what the phase found.
//!
//! # The held-out set, once
//!
//! [`Experiments::run_held_out`] runs the frozen candidate on the sealed
//! held-out set the manifest names, under a run-scoped authority covering
//! exactly those cases, after the search phase and never twice: a held-out
//! set exposed to one candidate twice is no longer held out.
//!
//! What runs here is sealed replay. A live reenactment, against configured
//! deployments, is refused until the runner can pin its route and price it.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::eval::{CaseSet, ExperimentTrialEntry, TrialArm};
use oath_core::time::{Clock, FixedClock, SystemClock, Timestamp};
use oath_telemetry::compare::RunComparison;
use oath_telemetry::eval::{EvalCase, EvalRunId, EvalRunRecord, HarnessVariant, RunIntent, Timing};
use oath_telemetry::experiment::{
    Arm, CaseRef, EXPERIMENT_MANIFEST_VERSION, EvaluationPlan, ExperimentId, ExperimentManifest,
    ExperimentReport, Hypothesis, OrderRule, Randomization, ReleaseGate, SealedSet, SeedRule,
    TrialPair, conclude, report,
};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

use super::EvalError;
use super::export::{ExportDirectory, digest_of};
use super::judge::Judge;
use super::runner::{Identifiers, Lab, digest, resolve_subsystems};
use crate::config::EmbeddingConfig;

/// What an experiment compares, before it is sealed.
#[derive(Debug, Clone)]
pub struct ExperimentPlan<'a> {
    /// The baseline.
    pub baseline: HarnessVariant,
    /// The candidate, naming the one surface it changes.
    pub candidate: HarnessVariant,
    /// Why the candidate should do better, if the experiment proposes it.
    pub hypothesis: Option<Hypothesis>,
    /// The search cases, in the order they run.
    pub search: &'a [EvalCase],
    /// The held-out cases the frozen candidate runs on once, sealed in the
    /// manifest by digest. Reading them is the evaluation runner's, under
    /// its authority.
    pub held_out: &'a [EvalCase],
    /// Pairs per case.
    pub repetitions: u32,
    /// The seed each repetition's is derived from.
    pub seed: u64,
}

/// Runs controlled experiments into one evaluation directory.
#[derive(Debug, Clone)]
pub struct Experiments {
    exports: ExportDirectory,
    timing: Timing,
    python: Option<PathBuf>,
    embedding: Option<EmbeddingConfig>,
    judge: Option<Arc<dyn Judge>>,
}

/// A pair's case, version and repetition.
type PairKey = (String, u32, u32);

/// A pair's baseline and candidate runs, as each trial is found.
type PairRuns = (Option<String>, Option<String>);

/// One trial pair's records, as read for a report.
struct ReadPair {
    repetition: u32,
    baseline: EvalRunRecord,
    candidate: EvalRunRecord,
    comparison: RunComparison,
}

impl Experiments {
    /// Experiments kept in `exports`, each trial's lab timed as `timing`
    /// says: a fixed clock started afresh for each lab, or the system's.
    #[must_use]
    pub const fn new(exports: ExportDirectory, timing: Timing) -> Self {
        Self {
            exports,
            timing,
            python: None,
            embedding: None,
            judge: None,
        }
    }

    /// Every lab runs Python from the managed runtime under `data_dir`.
    #[must_use]
    pub fn with_python(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.python = Some(data_dir.into());
        self
    }

    /// Every lab recalls by vector from `source`.
    #[must_use]
    pub fn with_embedding(mut self, source: EmbeddingConfig) -> Self {
        self.embedding = Some(source);
        self
    }

    /// Every lab asks `judge` its cases' `MODEL_JUDGE` oracles.
    #[must_use]
    pub fn with_judge(mut self, judge: Arc<dyn Judge>) -> Self {
        self.judge = Some(judge);
        self
    }

    /// The evaluation directory.
    #[must_use]
    pub const fn exports(&self) -> &ExportDirectory {
        &self.exports
    }

    /// Resolve and seal `plan`'s manifest without running anything.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] for an experiment that would measure a
    /// confound or nothing, or a case that is not valid, and
    /// [`EvalError::Encoding`] if a digest cannot be computed.
    pub fn plan(&self, plan: &ExperimentPlan<'_>) -> Result<ExperimentManifest, EvalError> {
        let refs = |cases: &[EvalCase], set: CaseSet| -> Result<Vec<CaseRef>, EvalError> {
            cases
                .iter()
                .map(|case| {
                    case.validate().map_err(EvalError::Case)?;
                    if case.set != set {
                        return Err(EvalError::Case(format!(
                            "case {}@{} is not in the {set:?} set",
                            case.id, case.version
                        )));
                    }
                    Ok(CaseRef {
                        case_id: case.id.clone(),
                        version: case.version,
                        digest: digest(case)?,
                    })
                })
                .collect()
        };
        let search = refs(plan.search, CaseSet::Search)?;
        let held_out = if plan.held_out.is_empty() {
            None
        } else {
            let mut sealed = refs(plan.held_out, CaseSet::HeldOut)?;
            sealed.sort();
            Some(SealedSet {
                digest: digest_of(&sealed)?,
                cases: u32::try_from(sealed.len()).unwrap_or(u32::MAX),
            })
        };
        let arm = |variant: &HarnessVariant| Arm {
            variant: variant.clone(),
            subsystems: resolve_subsystems(
                variant,
                self.python.is_some(),
                self.embedding.is_some(),
            ),
        };
        let mut manifest = ExperimentManifest {
            id: ExperimentId::unsealed(),
            manifest_version: EXPERIMENT_MANIFEST_VERSION,
            baseline: arm(&plan.baseline),
            candidate: arm(&plan.candidate),
            hypothesis: plan.hypothesis.clone(),
            evaluation: EvaluationPlan {
                search,
                held_out,
                run_mode: RunIntent::SealedReplay,
                repetitions: plan.repetitions,
                randomization: Randomization {
                    seed: plan.seed,
                    seeds: SeedRule::SeedPlusRepetition,
                    order: OrderRule::Alternating,
                },
            },
            release_gates: ReleaseGate::ALL.to_vec(),
        };
        manifest.validate().map_err(EvalError::Case)?;
        manifest.id = ExperimentId::from_digest(&digest_of(&manifest.unsealed())?);
        Ok(manifest)
    }

    /// Keep `manifest`, run its search set, record what the phase found, and
    /// report it as `access` sees it.
    ///
    /// `cases` are the manifest's search cases, each matching its digest.
    /// `access` is the person running it, who reads the runs in full.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] for a manifest that does not validate,
    /// cases that are not the ones it names, a live reenactment, or a reader
    /// below `FULL`; [`EvalError::Store`] for an experiment already kept; and
    /// what a run returns.
    pub async fn run(
        &self,
        manifest: &ExperimentManifest,
        cases: &[EvalCase],
        access: &TraceAccess,
    ) -> Result<ExperimentReport, EvalError> {
        manifest.validate().map_err(EvalError::Case)?;
        Self::runnable(manifest, access)?;
        let ordered = Self::matching(&manifest.evaluation.search, cases)?;
        self.exports.save_experiment(manifest)?;
        let pairs = self
            .run_phase(manifest, CaseSet::Search, &ordered, access)
            .await?;
        self.finish(manifest, CaseSet::Search, &pairs, access)
    }

    /// Run the frozen candidate of experiment `id`, and its baseline, once
    /// on the sealed held-out set its manifest names, and record what the
    /// phase found.
    ///
    /// `access` must carry a run-scoped held-out authority covering exactly
    /// `cases`.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] for an experiment not kept here;
    /// [`EvalError::Case`] for one with no held-out set, one whose search
    /// phase has not concluded, one whose held-out set was already exposed,
    /// cases that are not its sealed set, or an authority that does not
    /// cover them; and what a run returns.
    pub async fn run_held_out(
        &self,
        id: &ExperimentId,
        cases: &[EvalCase],
        access: &TraceAccess,
    ) -> Result<ExperimentReport, EvalError> {
        let manifest = self.exports.load_experiment(id)?;
        Self::runnable(&manifest, access)?;
        let Some(sealed) = &manifest.evaluation.held_out else {
            return Err(EvalError::Case(
                "the experiment names no held-out set".to_owned(),
            ));
        };
        let index = self.exports.index();
        if !index
            .phases(id.as_str())?
            .iter()
            .any(|p| p.phase == CaseSet::Search)
        {
            return Err(EvalError::Case(
                "the candidate is frozen once its search phase has concluded".to_owned(),
            ));
        }
        if index.held_out_exposed(id.as_str())? {
            return Err(EvalError::Case(
                "the held-out set was already run for this candidate, and a set run twice is \
                 no longer held out"
                    .to_owned(),
            ));
        }
        let mut refs = Vec::with_capacity(cases.len());
        for case in cases {
            if case.set != CaseSet::HeldOut {
                return Err(EvalError::Case(format!(
                    "case {}@{} is not a held-out case",
                    case.id, case.version
                )));
            }
            refs.push(CaseRef {
                case_id: case.id.clone(),
                version: case.version,
                digest: digest(case)?,
            });
        }
        let mut sorted = refs.clone();
        sorted.sort();
        if digest_of(&sorted)? != sealed.digest {
            return Err(EvalError::Case(
                "these are not the held-out cases the manifest sealed".to_owned(),
            ));
        }
        if cases
            .iter()
            .any(|c| !access.held_out_covers(&c.id, c.version))
        {
            return Err(EvalError::Case(
                "the held-out authority does not cover the sealed set".to_owned(),
            ));
        }
        let ordered = Self::matching(&refs, cases)?;
        let pairs = self
            .run_phase(&manifest, CaseSet::HeldOut, &ordered, access)
            .await?;
        self.finish(&manifest, CaseSet::HeldOut, &pairs, access)
    }

    /// Experiment `id` as `access` may see it: every phase's conclusion, and
    /// each case whose runs the reader may read.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] for an experiment not kept here, and
    /// what reading its runs returns.
    pub fn report(
        &self,
        id: &ExperimentId,
        access: &TraceAccess,
    ) -> Result<ExperimentReport, EvalError> {
        let manifest = self.exports.load_experiment(id)?;
        let pairs = self.read_pairs(&manifest, access)?;
        self.assemble(&manifest, &pairs)
    }

    fn runnable(manifest: &ExperimentManifest, access: &TraceAccess) -> Result<(), EvalError> {
        if manifest.evaluation.run_mode != RunIntent::SealedReplay {
            return Err(EvalError::Case(
                "this runner replays sealed cases; a live reenactment is not run here".to_owned(),
            ));
        }
        if access.visibility() != TraceVisibility::Full {
            return Err(EvalError::Case(
                "an experiment is run by a reader who may see its runs in full".to_owned(),
            ));
        }
        Ok(())
    }

    /// `cases` in `refs`' order, each matching its digest.
    fn matching<'c>(
        refs: &[CaseRef],
        cases: &'c [EvalCase],
    ) -> Result<Vec<&'c EvalCase>, EvalError> {
        if refs.len() != cases.len() {
            return Err(EvalError::Case(format!(
                "the manifest names {} cases and {} were given",
                refs.len(),
                cases.len()
            )));
        }
        refs.iter()
            .map(|r| {
                let case = cases
                    .iter()
                    .find(|c| c.id == r.case_id && c.version == r.version)
                    .ok_or_else(|| {
                        EvalError::Case(format!("case {}@{} was not given", r.case_id, r.version))
                    })?;
                if digest(case)? != r.digest {
                    return Err(EvalError::Case(format!(
                        "case {}@{} is not the case the manifest sealed",
                        r.case_id, r.version
                    )));
                }
                Ok(case)
            })
            .collect()
    }

    /// A new lab for one trial, named for the experiment, the phase, the
    /// case's position, the repetition and the arm.
    fn lab(&self, name: &str, seed: u64) -> Result<Lab, EvalError> {
        let clock: Arc<dyn Clock> = match self.timing {
            Timing::Synthetic => Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
            Timing::Measured => Arc::new(SystemClock),
        };
        let mut lab = Lab::open_in(
            self.exports.clone(),
            name,
            clock,
            self.timing,
            Identifiers::Seeded(seed),
        )?;
        if let Some(data_dir) = &self.python {
            lab = lab.with_python(data_dir);
        }
        if let Some(source) = &self.embedding {
            lab = lab.with_embedding(source.clone());
        }
        if let Some(judge) = &self.judge {
            lab = lab.with_judge(Arc::clone(judge));
        }
        Ok(lab)
    }

    async fn run_phase(
        &self,
        manifest: &ExperimentManifest,
        phase: CaseSet,
        cases: &[&EvalCase],
        access: &TraceAccess,
    ) -> Result<Vec<ReadPair>, EvalError> {
        let short = manifest.id.short(12);
        let letter = match phase {
            CaseSet::Search => 's',
            CaseSet::HeldOut => 'h',
        };
        let randomization = &manifest.evaluation.randomization;
        let mut pairs = Vec::new();
        for (index, case) in cases.iter().enumerate() {
            for repetition in 0..manifest.evaluation.repetitions {
                let seed = randomization.seed_of(repetition);
                let mut ran: [Option<(EvalRunRecord, Lab)>; 2] = [None, None];
                for (position, arm) in randomization.order_of(repetition).into_iter().enumerate() {
                    let (variant, tag) = match arm {
                        TrialArm::Baseline => (&manifest.baseline.variant, 'b'),
                        TrialArm::Candidate => (&manifest.candidate.variant, 'c'),
                    };
                    let lab = self.lab(
                        &format!("x{short}-{letter}{index:03}-{repetition:02}-{tag}"),
                        seed,
                    )?;
                    let record = lab.run(case, variant, access, "run").await?;
                    self.exports.index().record_trial(&ExperimentTrialEntry {
                        experiment_id: manifest.id.as_str().to_owned(),
                        case_id: case.id.clone(),
                        case_version: case.version,
                        case_set: case.set,
                        repetition,
                        arm,
                        position: u32::try_from(position).unwrap_or(1),
                        run_id: record.id.as_str().to_owned(),
                        recorded_at: record.ended_at,
                    })?;
                    ran[usize::from(arm == TrialArm::Candidate)] = Some((record, lab));
                }
                let [Some((baseline, b_lab)), Some((candidate, c_lab))] = ran else {
                    unreachable!("both arms ran");
                };
                let comparison = self.exports.compare_in(
                    &b_lab.store(),
                    &c_lab.store(),
                    access,
                    &baseline.id,
                    &candidate.id,
                )?;
                pairs.push(ReadPair {
                    repetition,
                    baseline,
                    candidate,
                    comparison,
                });
            }
        }
        Ok(pairs)
    }

    fn finish(
        &self,
        manifest: &ExperimentManifest,
        phase: CaseSet,
        pairs: &[ReadPair],
        access: &TraceAccess,
    ) -> Result<ExperimentReport, EvalError> {
        let views: Vec<TrialPair<'_>> = pairs.iter().map(ReadPair::view).collect();
        let completed_at = pairs
            .iter()
            .map(|p| p.candidate.ended_at.max(p.baseline.ended_at))
            .max()
            .unwrap_or(Timestamp::UNIX_EPOCH);
        self.exports
            .index()
            .record_phase(&conclude(&manifest.id, phase, &views, completed_at))?;
        let pairs = self.read_pairs(manifest, access)?;
        self.assemble(manifest, &pairs)
    }

    /// Every trial pair of `manifest` a reader may see, each run and the
    /// comparison read under `access`.
    fn read_pairs(
        &self,
        manifest: &ExperimentManifest,
        access: &TraceAccess,
    ) -> Result<Vec<ReadPair>, EvalError> {
        let covered: std::collections::BTreeSet<(String, u32)> =
            access.held_out_cases().into_iter().collect();
        let trials = self
            .exports
            .index()
            .trials(manifest.id.as_str(), &covered)?;
        let mut pairs = Vec::new();
        let mut waiting: std::collections::BTreeMap<PairKey, PairRuns> =
            std::collections::BTreeMap::new();
        let mut order = Vec::new();
        for trial in trials {
            let key = (trial.case_id.clone(), trial.case_version, trial.repetition);
            let slot = waiting.entry(key.clone()).or_insert_with(|| {
                order.push(key.clone());
                (None, None)
            });
            match trial.arm {
                TrialArm::Baseline => slot.0 = Some(trial.run_id),
                TrialArm::Candidate => slot.1 = Some(trial.run_id),
            }
        }
        for key in order {
            let Some((Some(b), Some(c))) = waiting.remove(&key) else {
                // A pair whose second run never finished is no pair.
                continue;
            };
            let (b, c) = (run_id(&b)?, run_id(&c)?);
            let (Some(b_store), Some(c_store)) = (
                self.exports.lab_store(access, &b)?,
                self.exports.lab_store(access, &c)?,
            ) else {
                continue;
            };
            pairs.push(ReadPair {
                repetition: key.2,
                baseline: self.exports.open_run(&b_store, access, &b)?,
                candidate: self.exports.open_run(&c_store, access, &c)?,
                comparison: self
                    .exports
                    .comparison_of(&b_store, &c_store, access, &b, &c)?,
            });
        }
        Ok(pairs)
    }

    fn assemble(
        &self,
        manifest: &ExperimentManifest,
        pairs: &[ReadPair],
    ) -> Result<ExperimentReport, EvalError> {
        let phases = self.exports.index().phases(manifest.id.as_str())?;
        let views: Vec<TrialPair<'_>> = pairs.iter().map(ReadPair::view).collect();
        Ok(report(manifest, &phases, &views))
    }
}

impl ReadPair {
    fn view(&self) -> TrialPair<'_> {
        TrialPair {
            repetition: self.repetition,
            baseline: &self.baseline,
            candidate: &self.candidate,
            comparison: &self.comparison,
        }
    }
}

fn run_id(text: &str) -> Result<EvalRunId, EvalError> {
    text.strip_prefix(EvalRunId::PREFIX)
        .filter(|d| !d.is_empty())
        .map(EvalRunId::from_digest)
        .ok_or(EvalError::Integrity {
            what: "experiment trial's run".to_owned(),
        })
}
