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
//! # Live
//!
//! A live experiment runs against the person's configured deployments,
//! every arm with dynamic routing off held to the one its manifest names,
//! so the model is the same for both. The most it could spend is bounded before
//! it starts and refused over the person's ceiling, and what each trial spent
//! is read back as it goes, stopping at the ceiling.
//!
//! # Routing regret
//!
//! [`Experiments::regret`] weighs a live run's routing choice against each
//! other route its router found eligible, in evaluation only.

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

use oath_core::eval::{EvaluationSpendEntry, SpendPurpose};

use super::EvalError;
use super::export::{ExportDirectory, digest_of};
use super::judge::Judge;
use super::runner::{Identifiers, Lab, LiveModels, digest, resolve_subsystems};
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
    /// For a live experiment, the most it may spend, in micro-units: one
    /// whose bound is over it is refused before it starts, and one that
    /// reaches it while running stops.
    pub ceiling_micros: Option<u64>,
}

/// Runs controlled experiments into one evaluation directory.
#[derive(Debug, Clone)]
pub struct Experiments {
    exports: ExportDirectory,
    timing: Timing,
    python: Option<PathBuf>,
    embedding: Option<EmbeddingConfig>,
    judge: Option<Arc<dyn Judge>>,
    live: Option<LiveModels>,
    resolver: Option<Arc<dyn oath_inference::credential::CredentialResolver>>,
    toolchain: Option<Arc<oath_execution::sandbox::toolchain::Toolchain>>,
    programs: Arc<super::runner::ProgramsProbed>,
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
    pub fn new(exports: ExportDirectory, timing: Timing) -> Self {
        Self {
            exports,
            timing,
            python: None,
            embedding: None,
            judge: None,
            live: None,
            resolver: None,
            toolchain: None,
            programs: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
        }
    }

    /// Every lab runs live against `models`: an experiment planned here is a
    /// live reenactment, held to `models`' deployment wherever an arm switches
    /// dynamic routing off.
    #[must_use]
    pub fn live(mut self, models: LiveModels) -> Self {
        self.live = Some(models);
        self
    }

    /// Every lab resolves live credentials with `resolver`.
    #[must_use]
    pub fn with_credential_resolver(
        mut self,
        resolver: Arc<dyn oath_inference::credential::CredentialResolver>,
    ) -> Self {
        self.resolver = Some(resolver);
        self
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

    /// Every lab shows its runs the person's toolchain, `toolchain`, judged
    /// once by [`super::judge_toolchain`].
    #[must_use]
    pub fn with_toolchain(
        mut self,
        toolchain: Arc<oath_execution::sandbox::toolchain::Toolchain>,
    ) -> Self {
        self.toolchain = Some(toolchain);
        self
    }

    /// Whether every lab's sandbox runs each program `cases` require, each
    /// probed once, before any trial runs: an experiment one of whose cases
    /// would be refused is refused whole, nothing spent. Its search phase asks
    /// it of its search cases; a caller holding its sealed held-out cases too
    /// asks it of both before the search phase, so a held-out case that cannot
    /// run here is found before anything is spent on the search.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] naming the first case and program that
    /// does not run here, and why.
    pub async fn requirements_held<'c>(
        &self,
        cases: impl IntoIterator<Item = &'c EvalCase>,
    ) -> Result<(), EvalError> {
        let backend: Arc<dyn oath_execution::sandbox::SandboxBackend> =
            Arc::new(oath_execution::sandbox::BubblewrapBackend::locate());
        for case in cases {
            super::runner::programs_held_in(
                &backend,
                self.toolchain.as_ref(),
                case,
                &self.programs,
            )
            .await?;
        }
        Ok(())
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
                self.live.as_ref().map(|l| l.deployment.as_str()),
            ),
        };
        let live = match &self.live {
            None => None,
            Some(models) => Some(self.bound(models, plan)?),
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
                run_mode: if live.is_some() {
                    RunIntent::LiveReenactment
                } else {
                    RunIntent::SealedReplay
                },
                repetitions: plan.repetitions,
                randomization: Randomization {
                    seed: plan.seed,
                    seeds: SeedRule::SeedPlusRepetition,
                    order: OrderRule::Alternating,
                },
                live,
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
        self.runnable(manifest, access)?;
        let ordered = Self::matching(&manifest.evaluation.search, cases)?;
        self.requirements_held(ordered.iter().copied()).await?;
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
        self.runnable(&manifest, access)?;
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
        self.requirements_held(ordered.iter().copied()).await?;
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

    /// The live plan for `plan` against `models`: the most every trial and
    /// every judgement could spend, refused over the ceiling or where it
    /// cannot be bounded, and the case's requirements checked against the
    /// deployment it is held to.
    fn bound(
        &self,
        models: &LiveModels,
        plan: &ExperimentPlan<'_>,
    ) -> Result<oath_telemetry::experiment::LivePlan, EvalError> {
        let ceiling = plan.ceiling_micros.ok_or_else(|| {
            EvalError::Case("a live experiment names the most it may spend".to_owned())
        })?;
        let declarations = crate::models::read_declarations(&models.directories)?;
        let prices = super::cost::Prices::of(
            &declarations,
            &crate::models::plan_deployments(&declarations, &models.directories),
        );
        let held = prices.deployment(&models.deployment)?;
        let price_of = |variant: &HarnessVariant| {
            if variant
                .disabled
                .contains(&oath_core::eval::Subsystem::DynamicRouting)
            {
                Ok(held)
            } else {
                prices.dearest()
            }
        };
        let (baseline, candidate) = (price_of(&plan.baseline)?, price_of(&plan.candidate)?);
        let per_call = self.judge.as_ref().map_or(0, |j| j.call_bound());
        let mut bound = 0u64;
        for case in plan.search.iter().chain(plan.held_out) {
            super::cost::requirements_met(case, &declarations, &models.deployment)?;
            let pair = super::cost::case_bound(case, baseline)?
                .saturating_add(super::cost::case_bound(case, candidate)?)
                .saturating_add(super::cost::judge_bound(case, per_call).saturating_mul(2));
            bound = bound.saturating_add(pair.saturating_mul(u64::from(plan.repetitions)));
        }
        if bound > ceiling {
            return Err(EvalError::Case(format!(
                "the experiment could spend {bound} micro-units, over the ceiling of {ceiling}"
            )));
        }
        Ok(oath_telemetry::experiment::LivePlan {
            deployment: models.deployment.clone(),
            ceiling_micros: ceiling,
            bound_micros: bound,
        })
    }

    fn runnable(
        &self,
        manifest: &ExperimentManifest,
        access: &TraceAccess,
    ) -> Result<(), EvalError> {
        match (&manifest.evaluation.live, &self.live) {
            (None, None) => {}
            (Some(plan), Some(models)) if plan.deployment == models.deployment => {}
            (Some(_), _) => {
                return Err(EvalError::Case(
                    "a live experiment runs against the deployment its manifest names".to_owned(),
                ));
            }
            (None, Some(_)) => {
                return Err(EvalError::Case(
                    "a sealed experiment replays its cases' scripts, not a deployment".to_owned(),
                ));
            }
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
        let mut lab = Lab::open_in(
            self.exports.clone(),
            name,
            self.clock(),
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
        if let Some(models) = &self.live {
            lab = lab.live(models.clone());
        }
        if let Some(resolver) = &self.resolver {
            lab = lab.with_credential_resolver(Arc::clone(resolver));
        }
        if let Some(toolchain) = &self.toolchain {
            lab = lab.with_toolchain(Arc::clone(toolchain));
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
        // What the experiment has spent: every trial so far, the judge's
        // included, so a live experiment stops at its ceiling.
        let ceiling = manifest.evaluation.live.as_ref().map(|l| l.ceiling_micros);
        // Its judging, across its phases, is kept in the spending ledger as
        // each trial is judged: a later phase starts from it.
        let mut spent = match ceiling {
            Some(_) => self.trials_spent(manifest, access)?.saturating_add(
                self.exports
                    .index()
                    .spent_on(SpendPurpose::Judging, manifest.id.as_str())?,
            ),
            None => 0,
        };
        let mut judged_so_far = self.judge_spent()?;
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
                    if let Some(ceiling) = ceiling {
                        let trial =
                            super::cost::spent_at_most(&lab.store(), None)?.ok_or_else(|| {
                                EvalError::Case(
                                    "a trial's cost could not be told, so the ceiling cannot be \
                                 kept; the experiment stops"
                                        .to_owned(),
                                )
                            })?;
                        let judged_now = self.judge_spent()?;
                        let judged = judged_now.saturating_sub(judged_so_far);
                        judged_so_far = judged_now;
                        if judged > 0 {
                            self.exports
                                .index()
                                .record_spending(&EvaluationSpendEntry {
                                    purpose: SpendPurpose::Judging,
                                    subject: manifest.id.as_str().to_owned(),
                                    spent_micros: judged,
                                    spent_at: self.exports.now(),
                                })?;
                        }
                        spent = spent.saturating_add(trial).saturating_add(judged);
                        if spent > ceiling {
                            return Err(EvalError::Case(format!(
                                "the experiment reached its ceiling of {ceiling} micro-units \
                                 and stops"
                            )));
                        }
                    }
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

    /// Weigh live run `run`'s routing choice: run its case again on each other
    /// route its router found eligible, each held to it, score every run's
    /// utility by the person's routing preferences, and record the regret.
    ///
    /// Spends at most `ceiling_micros`: the alternatives' bound is checked
    /// before any runs, and what each spent after it does.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] without live models, for a run that is
    /// not a live search run whose router chose among several routes, for
    /// alternatives whose cost cannot be bounded or is over the ceiling, and
    /// [`EvalError::NotFound`] for a run `access` may not discover.
    pub async fn regret(
        &self,
        run: &EvalRunId,
        access: &TraceAccess,
        ceiling_micros: u64,
    ) -> Result<oath_telemetry::regret::RoutingRegret, EvalError> {
        use oath_core::eval::{Subsystem, SubsystemState};
        let models = self.live.as_ref().ok_or_else(|| {
            EvalError::Case("regret is measured against configured deployments".to_owned())
        })?;
        if access.visibility() != TraceVisibility::Full {
            return Err(EvalError::Case(
                "regret is weighed by a reader who may see the runs in full".to_owned(),
            ));
        }
        let store = self
            .exports
            .lab_store(access, run)?
            .ok_or(EvalError::NotFound)?;
        let record = self.exports.open_run(&store, access, run)?;
        if record.case_set != CaseSet::Search {
            return Err(EvalError::Case(
                "regret is measured on search cases only: a held-out case run once per route \
                 would be exposed once per route"
                    .to_owned(),
            ));
        }
        if !matches!(
            record.run_mode,
            oath_telemetry::eval::RunMode::LiveReenactment
        ) {
            return Err(EvalError::Case(
                "regret weighs a live run's routing choice".to_owned(),
            ));
        }
        if !record
            .subsystems
            .iter()
            .any(|r| r.subsystem == Subsystem::DynamicRouting && r.state == SubsystemState::Enabled)
        {
            return Err(EvalError::Case(
                "the run's routing was held to one deployment, so its router chose nothing"
                    .to_owned(),
            ));
        }
        let (selected, eligible) = first_choice(&store, record.session_id)?;
        let alternatives: Vec<String> = eligible.into_iter().filter(|d| *d != selected).collect();
        if alternatives.is_empty() {
            return Err(EvalError::Case(
                "the run's router found one eligible route, so there is nothing to regret"
                    .to_owned(),
            ));
        }
        let case = self
            .exports
            .open_case(access, &record.case_id, record.case_version)?;
        let declarations = crate::models::read_declarations(&models.directories)?;
        let prices = super::cost::Prices::of(
            &declarations,
            &crate::models::plan_deployments(&declarations, &models.directories),
        );
        let per_call = self.judge.as_ref().map_or(0, |j| j.call_bound());
        let mut bound = 0u64;
        for alternative in &alternatives {
            bound = bound
                .saturating_add(super::cost::case_bound(
                    &case,
                    prices.deployment(alternative)?,
                )?)
                .saturating_add(super::cost::judge_bound(&case, per_call));
        }
        if bound > ceiling_micros {
            return Err(EvalError::Case(format!(
                "the alternatives could spend {bound} micro-units, over the ceiling of \
                 {ceiling_micros}"
            )));
        }
        let preferences = declarations.preferences();
        let weights = oath_telemetry::regret::UtilityWeights {
            cost_weight: preferences.cost_weight,
            latency_weight: preferences.latency_weight,
        };

        let base = format!("r{}", short(run.as_str(), 12));
        let judge_before = self.judge_spent()?;
        let mut spent = 0u64;
        let mut outcomes = Vec::with_capacity(alternatives.len());
        for (n, alternative) in alternatives.iter().enumerate() {
            let mut lab = Lab::open_in(
                self.exports.clone(),
                &fresh_lab_name(&self.exports, &format!("{base}-{n:02}")),
                self.clock(),
                self.timing,
                Identifiers::System,
            )?
            .live(LiveModels {
                deployment: alternative.clone(),
                ..models.clone()
            });
            if let Some(resolver) = &self.resolver {
                lab = lab.with_credential_resolver(Arc::clone(resolver));
            }
            if let Some(judge) = &self.judge {
                lab = lab.with_judge(Arc::clone(judge));
            }
            if let Some(toolchain) = &self.toolchain {
                lab = lab.with_toolchain(Arc::clone(toolchain));
            }
            let variant = record.variant.without(
                Subsystem::DynamicRouting,
                format!("{}@{alternative}", record.variant.name),
            );
            let ran = lab.run(&case, &variant, access, "run").await?;
            // A cost nothing bounds cannot be kept to the ceiling: regret
            // stops, as an experiment does. One only bounded is kept to the
            // ceiling by its bound and measured as a cost that cannot be told.
            let cost = super::cost::spent(&lab.store(), None)?.ok_or_else(|| {
                EvalError::Case(format!(
                    "a run on {alternative} reported a cost that could not be told, so the \
                     ceiling cannot be kept; regret stops"
                ))
            })?;
            spent = spent.saturating_add(cost.at_most);
            if spent.saturating_add(self.judge_spent()?.saturating_sub(judge_before))
                > ceiling_micros
            {
                return Err(EvalError::Case(format!(
                    "regret reached its ceiling of {ceiling_micros} micro-units and stops"
                )));
            }
            outcomes.push(oath_telemetry::regret::RouteOutcome::of(
                alternative,
                &ran,
                cost.told.then_some(cost.at_ordinary),
            ));
        }
        let chosen = oath_telemetry::regret::RouteOutcome::of(
            &selected,
            &record,
            super::cost::cost_compared(&store, Some(record.session_id))?,
        );
        let regret = oath_telemetry::regret::regret(
            &record.case_id,
            record.case_version,
            weights,
            chosen,
            outcomes,
        );
        self.exports.save_regret(&regret, run)
    }

    /// A clock for a lab: fixed and started afresh, or the system's.
    fn clock(&self) -> Arc<dyn Clock> {
        match self.timing {
            Timing::Synthetic => Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
            Timing::Measured => Arc::new(SystemClock),
        }
    }

    /// What the judge has spent so far, for a ceiling.
    fn judge_spent(&self) -> Result<u64, EvalError> {
        match &self.judge {
            None => Ok(0),
            Some(judge) => judge
                .spent()?
                .ok_or_else(|| EvalError::Case("the judge's cost could not be told".to_owned())),
        }
    }

    /// What every trial `manifest` already recorded spent, read back from
    /// each trial's lab.
    fn trials_spent(
        &self,
        manifest: &ExperimentManifest,
        access: &TraceAccess,
    ) -> Result<u64, EvalError> {
        let covered: std::collections::BTreeSet<(String, u32)> =
            access.held_out_cases().into_iter().collect();
        let mut total = 0u64;
        for trial in self
            .exports
            .index()
            .trials(manifest.id.as_str(), &covered)?
        {
            let id = run_id(&trial.run_id)?;
            let Some(store) = self.exports.lab_store(access, &id)? else {
                continue;
            };
            total = total.saturating_add(super::cost::spent_at_most(&store, None)?.ok_or_else(
                || EvalError::Case("an earlier trial's cost could not be told".to_owned()),
            )?);
        }
        Ok(total)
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

/// The deployment the run's first route decision chose, and every
/// deployment it found eligible, by their configured names: the decision
/// its task's lease began from, which later decisions in the lease hold to.
fn first_choice(
    store: &super::source::ReadOnlyStore,
    session: oath_core::ids::SessionId,
) -> Result<(String, Vec<String>), EvalError> {
    use oath_store::EventStore as _;
    use oath_store::repository::{catalog, inference};
    let events = store
        .events()
        .read(&oath_store::EventQuery::for_session(session))?;
    let decision = events
        .iter()
        .find_map(|e| match &e.payload {
            oath_core::event::DomainEvent::RouteSelected(selected) => {
                Some(selected.route_decision_id)
            }
            _ => None,
        })
        .ok_or_else(|| EvalError::Case("the run made no route decision".to_owned()))?;
    let reader = store.database().reader()?;
    let route = inference::get_route(&reader, decision)?.ok_or(EvalError::Integrity {
        what: "a run's route decision".to_owned(),
    })?;
    let name = |id| -> Result<String, EvalError> {
        catalog::get_deployment(&reader, id)?
            .map(|d| d.name)
            .ok_or(EvalError::Integrity {
                what: "a route decision's deployment".to_owned(),
            })
    };
    let selected = name(route.selected_deployment_id)?;
    let mut eligible = Vec::new();
    for candidate in &route.candidate_scores {
        let n = name(candidate.deployment_id)?;
        if !eligible.contains(&n) {
            eligible.push(n);
        }
    }
    Ok((selected, eligible))
}

/// The first `n` characters of an identity's digest.
fn short(id: &str, n: usize) -> String {
    let digest = id.rsplit([':', '_']).next().unwrap_or(id);
    digest.chars().take(n).collect()
}

/// `base`, or `base` with a counter, whichever no lab has taken.
fn fresh_lab_name(exports: &ExportDirectory, base: &str) -> String {
    let mut name = base.to_owned();
    let mut n = 1u32;
    while exports.root().join("labs").join(&name).exists() {
        n += 1;
        name = format!("{base}-{n}");
    }
    name
}
