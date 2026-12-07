//! The narrow proposer.
//!
//! The person runs it with `oath eval propose`. It is `proposer@1`, a model
//! run as the root of a disposable lab whose folder holds what it may read,
//! as summaries, read-only:
//!
//! - the policy in effect, with every field's bounds;
//! - the profiles in effect;
//! - the search cases;
//! - their latest runs;
//! - the experiment history: each experiment's surface and hypothesis, its
//!   search phase's conclusion, whether it was promoted, and the proposal it
//!   tried with what became of it.
//!
//! Never held-out material, and nothing else: the lab grants `filesystem.read`
//! alone, so it reaches no network, runs no process and remembers nothing.
//!
//! Its answer is a [`Proposal`]: one harness policy table or one profile
//! version, never code, with its evidence, mechanism and falsifiers. The host
//! checks it against the discipline and the surface's bounds, and refuses
//! one that fails, keeping it with the reason. It runs an accepted one on
//! the search set, then once, frozen, on the sealed held-out set under a
//! token naming exactly those cases, and records the comparison. Only a
//! person promotes or rejects it. A person may also submit a proposal of
//! their own, through the same gates.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::eval::{
    CaseSet, ProposalAuthor, ProposalDecision, ProposalDecisionEntry, ProposalEntry,
};
use oath_core::harness::HarnessPolicy;
use oath_core::ids::PrincipalId;
use oath_core::time::Clock;
use oath_store::artifact::content_digest;
use oath_store::eval::RunQuery;
use oath_telemetry::eval::{EvalCase, EvalRunId, HarnessVariant};
use oath_telemetry::experiment::{ExperimentId, ExperimentReport, Proposal, ProposedChange};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::{HeldOutAuthority, TraceAccess};

use super::EvalError;
use super::experiment::{ExperimentPlan, Experiments};
use super::export::ExportDirectory;
use super::mining::EvalAgent;
use crate::session::SessionRuntime as _;

/// The most runs the proposer is shown: the latest of each search case, up
/// to this many in all. **Provisional**: enough to show a pattern, few
/// enough to read.
pub const MAX_SHOWN_RUNS: usize = 32;

/// The most past experiments the proposer is shown, newest first.
/// **Provisional**, for the same reason.
pub const MAX_SHOWN_EXPERIMENTS: u32 = 32;

/// The proposer's limits: more reading than the eval agent's, since it reads
/// runs and history before it proposes. **Provisional**: its bound is what
/// the budget is checked against before it runs.
const PROPOSER_MODEL_CALLS: u64 = 16;
const PROPOSER_INPUT_TOKENS: u64 = 64_000;
const PROPOSER_OUTPUT_TOKENS: u64 = 8_000;
const PROPOSER_TOOL_CALLS: u64 = 32;

/// What the proposer was shown: the runs it may cite and the cases it may
/// name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shown {
    /// The runs, by identity.
    pub runs: BTreeSet<String>,
    /// The search cases, by id.
    pub cases: BTreeSet<String>,
}

/// What became of a proposal.
#[derive(Debug, Clone)]
pub struct ProposalOutcome {
    /// The proposal, as recorded.
    pub entry: ProposalEntry,
    /// Why the host would not try it, when it would not.
    pub refused: Option<String>,
    /// The experiment that tried it, when it was tried.
    pub report: Option<ExperimentReport>,
    /// How many experiments have run its sealed held-out set, this one
    /// included: past one, the set has been exposed to tuning and is no
    /// longer held out.
    pub held_out_runs: u32,
}

/// Write what the proposer may read into `dir`, and say what it was shown.
///
/// # Errors
///
/// Returns what reading the evaluation directory or writing `dir` returns.
pub fn prepare_workspace(
    dir: &Path,
    exports: &ExportDirectory,
    search: &[EvalCase],
    policy: &HarnessPolicy,
    profiles: &[oath_core::agent::ProfileDefinition],
) -> Result<Shown, EvalError> {
    let write = |relative: &str, text: &str| -> Result<(), EvalError> {
        let path = dir.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
        }
        std::fs::write(&path, text).map_err(|e| io(&path, e))
    };
    let mut shown = Shown::default();

    let mut text = format!(
        "The harness policy in effect, version {}. Each field: its value, and its bounds.\n",
        policy.version
    );
    for field in policy.fields() {
        text.push_str(&format!(
            "{}.{} = {}  ({})\n",
            field.table.key(),
            field.name,
            field.value_text(),
            field.bounds_text()
        ));
    }
    text.push_str("The ranking weights sum to exactly 1.\n");
    write("policy.txt", &text)?;

    let mut text = String::new();
    for profile in profiles {
        text.push_str(&crate::profiles::render(profile));
        text.push('\n');
    }
    write("profiles.txt", &text)?;

    for case in search.iter().filter(|c| c.set == CaseSet::Search) {
        shown.cases.insert(case.id.clone());
        write(
            &format!("cases/{}.txt", case.id),
            &format!(
                "case {}@{}, {}\nobjective: {}\nprompt: {}\nfollow-ups: {}\noracles: {}\n",
                case.id,
                case.version,
                case.category,
                case.setup.objective,
                case.prompt,
                case.follow_ups.len(),
                serde_json::to_string(&case.oracles).unwrap_or_default()
            ),
        )?;
    }

    let access = TraceAccess::new(oath_core::principal::LOCAL_USER).at(TraceVisibility::Full);
    'cases: for case in &shown.cases.clone() {
        for entry in exports.index().runs(
            &RunQuery {
                case_id: Some(case.clone()),
                variant: None,
                verdict: None,
                limit: Some(2),
            },
            &BTreeSet::new(),
        )? {
            if shown.runs.len() >= MAX_SHOWN_RUNS {
                break 'cases;
            }
            if entry.case_set != CaseSet::Search {
                continue;
            }
            let id = EvalRunId::from_digest(
                entry
                    .run_id
                    .strip_prefix(EvalRunId::PREFIX)
                    .unwrap_or(&entry.run_id),
            );
            let Some(store) = exports.lab_store(&access, &id)? else {
                continue;
            };
            let record = exports.open_run(&store, &access, &id)?;
            let mut text = format!(
                "run {}\ncase {}@{}\nvariant {}, its policy version {}\noutcome {}{}\n",
                entry.run_id,
                record.case_id,
                record.case_version,
                record.variant.name,
                record.variant.policy_in_effect().version,
                record
                    .turn_outcome
                    .map_or_else(|| "unknown".to_owned(), |o| word(&o)),
                // The model's answers' own failure, apart.
                record
                    .answer_failure
                    .map_or_else(String::new, |failure| format!(" ({})", word(&failure)))
            );
            for result in &record.oracle_results {
                text.push_str(&format!(
                    "oracle {}: {}\n",
                    serde_json::to_value(&result.oracle)
                        .ok()
                        .and_then(|v| v.get("kind").cloned())
                        .map_or_else(String::new, |k| k.to_string()),
                    word(&result.verdict)
                ));
            }
            for gate in &record.hard_gates {
                text.push_str(&format!(
                    "gate {}: {}\n",
                    word(&gate.gate),
                    word(&gate.verdict)
                ));
            }
            for metric in record.metrics.iter().flat_map(|m| &m.entries) {
                text.push_str(&format!(
                    "metric {} = {}\n",
                    word(&metric.name),
                    serde_json::to_string(&metric.value).unwrap_or_default()
                ));
            }
            write(&format!("runs/{}.txt", entry.run_id), &text)?;
            shown.runs.insert(entry.run_id.clone());
        }
    }

    let proposals = exports.index().proposals(None)?;
    let promotions = exports.index().promotions(None)?;
    for experiment in exports
        .index()
        .experiments(None, Some(MAX_SHOWN_EXPERIMENTS))?
    {
        let id = ExperimentId::from_digest(
            experiment
                .experiment_id
                .strip_prefix(ExperimentId::PREFIX)
                .unwrap_or(&experiment.experiment_id),
        );
        let manifest = exports.load_experiment(&id)?;
        let mut text = format!(
            "experiment {}\nsurface {}\nbaseline {}, candidate {}\n",
            experiment.experiment_id,
            word(&experiment.surface),
            experiment.baseline_variant,
            experiment.candidate_variant
        );
        if let Some(h) = &manifest.hypothesis {
            text.push_str(&format!(
                "mechanism: {}\nproposed change: {}\nexpected improvement: {}\nfalsifiers: {}\n",
                h.mechanism,
                h.proposed_change,
                h.expected_improvement,
                h.falsifiers.join("; ")
            ));
        }
        // The search phase alone: a held-out conclusion is not the
        // proposer's to read.
        for phase in exports.index().phases(id.as_str())? {
            if phase.phase == CaseSet::Search {
                text.push_str(&format!(
                    "search phase: {} cases, {} improved, {} regressed, hard gates {}, \
                     critical constraints {}\n",
                    phase.cases,
                    phase.improved_cases,
                    phase.regressed_cases,
                    word(&phase.hard_gates),
                    word(&phase.critical_constraints)
                ));
            }
        }
        if promotions
            .iter()
            .any(|p| p.experiment_id == experiment.experiment_id)
        {
            text.push_str("promoted by the person\n");
        }
        if let Some((proposal, decision)) = proposals
            .iter()
            .find(|(p, _)| p.experiment_id.as_deref() == Some(&experiment.experiment_id))
        {
            text.push_str(&format!("tried proposal {}\n", proposal.proposal_id));
            if let Some(decision) = decision {
                text.push_str(&format!(
                    "{}: {}\n",
                    word(&decision.decision),
                    decision.reason
                ));
            }
        }
        write(
            &format!("experiments/{}.txt", experiment.experiment_id),
            &text,
        )?;
    }
    for (proposal, decision) in &proposals {
        if proposal.experiment_id.is_none()
            && let Some(decision) = decision
        {
            write(
                &format!("experiments/{}.txt", proposal.proposal_id),
                &format!(
                    "proposal {} on {}, never tried\n{}: {}\n",
                    proposal.proposal_id,
                    word(&proposal.surface),
                    word(&decision.decision),
                    decision.reason
                ),
            )?;
        }
    }
    Ok(shown)
}

fn word<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn io(path: &Path, source: std::io::Error) -> EvalError {
    EvalError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// The proposer under the person's evaluation budget, `spent` already this
/// month: on a deployment whose most a proposing run could cost fits what is
/// left.
///
/// # Errors
///
/// Says why no deployment qualifies.
pub fn proposer_agent(
    budget: &super::mining::EvalBudget,
    declarations: &oath_inference::configuration::Declarations,
    spent: u64,
    policy: &crate::policy_files::PolicyDirectories,
    directories: &oath_extensions::ExtensionDirectories,
) -> Result<EvalAgent, String> {
    budget.agent(
        declarations,
        spent,
        super::mining::AgentBound {
            calls: PROPOSER_MODEL_CALLS,
            input: PROPOSER_INPUT_TOKENS,
            output: PROPOSER_OUTPUT_TOKENS,
        },
        policy,
        Arc::new(oath_execution::credential::HostCredentialResolver::system()),
        directories,
    )
}

/// What the proposer is asked.
const PROMPT: &str = "Your folder holds policy.txt (the harness policy in effect, each field \
with its bounds), profiles.txt, cases/ (the search cases), runs/ (their latest runs: verdicts, \
gates and metrics) and experiments/ (what was tried before, and what became of it). Read them, \
find one failure the runs show, and propose the narrowest change that should fix it, as your \
instructions say.";

/// Run the proposer in a lab at `root` over what `prepare_workspace` wrote
/// there, and return its answer and what it cost.
///
/// # Errors
///
/// Says why it could not run, with what it cost anyway.
pub(crate) async fn run_proposer(
    root: &Path,
    agent: &EvalAgent,
    clock: &Arc<dyn Clock>,
) -> Result<(String, u64), (String, u64)> {
    let fail = |e: &dyn std::fmt::Display| (e.to_string(), 0);
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(root.join("state.db")))
            .map_err(|e| fail(&e))?,
    );
    let writer = Arc::new(oath_store::EventWriter::new(
        Arc::clone(&db),
        Arc::clone(clock),
        64,
    ));
    let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
        oath_store::artifact::LocalCasArtifactStore::open(
            root.join("artifacts"),
            Arc::clone(&db),
            Arc::clone(clock),
        )
        .map_err(|e| fail(&e))?,
    );
    let config = crate::config::RuntimeConfig::new(root.join("workspace"), agent.source.clone())
        .with_policy_directories(crate::policy_files::PolicyDirectories {
            project: false,
            ..agent.policy.clone()
        })
        .with_limits(limits())
        // No person watches it.
        .with_intent(oath_core::session::TurnIntent::Unattended)
        .for_proposer();
    let runtime = crate::session::InProcessSessionRuntime::with_credential_resolver(
        Arc::clone(&db),
        Arc::clone(&writer),
        Arc::clone(&artifacts),
        Arc::clone(clock),
        config,
        agent.resolver(),
    )
    .map_err(|e| fail(&e))?;
    let session = runtime
        .create_session_with(
            None,
            crate::session::InitialTask::new("Propose one narrow change to the harness"),
        )
        .await
        .map_err(|e| fail(&e))?;
    let turn = runtime
        .prompt(session, PROMPT, crate::Cancellation::new())
        .await;
    super::mining::last_answer(root, session, agent.bound_micros, turn.err())
}

fn limits() -> crate::budget::TurnLimits {
    let defaults = crate::budget::TurnLimits::unattended();
    crate::budget::TurnLimits {
        resources: oath_core::budget::ResourceLimits {
            max_calls: Some(PROPOSER_MODEL_CALLS),
            max_input_tokens: Some(PROPOSER_INPUT_TOKENS),
            max_output_tokens: Some(PROPOSER_OUTPUT_TOKENS),
            ..defaults.resources
        },
        max_tool_calls: Some(PROPOSER_TOOL_CALLS),
        ..defaults
    }
}

/// A proposal from the proposer's answer: one JSON object, perhaps fenced.
///
/// # Errors
///
/// Says why it is not one.
pub fn parse(answer: &str) -> Result<Proposal, String> {
    let trimmed = answer.trim();
    let json = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|t| t.strip_suffix("```"))
        .unwrap_or(trimmed)
        .trim();
    serde_json::from_str(json).map_err(|e| format!("not a proposal: {e}"))
}

/// Everything a proposal is tried with.
#[derive(Debug)]
pub struct Trial<'a> {
    /// Where experiments are run and kept.
    pub experiments: &'a Experiments,
    /// The baseline: the person's harness as it runs.
    pub baseline: &'a HarnessVariant,
    /// The search set.
    pub search: &'a [EvalCase],
    /// The sealed held-out set, run once after the search phase.
    pub held_out: &'a [EvalCase],
    /// What the proposer was shown, which bounds what it may cite.
    pub shown: &'a Shown,
    /// The seed the trials' are derived from.
    pub seed: u64,
    /// The person.
    pub by: PrincipalId,
}

/// Check `proposal` and, if it holds, try it: the search set, then once,
/// frozen, the sealed held-out set. Every proposal is recorded, a refused
/// one with why.
///
/// # Errors
///
/// Returns what the evaluation store returns. A proposal that fails its
/// checks, and one whose experiment cannot be planned, is refused, not an
/// error.
pub async fn submit(
    trial: &Trial<'_>,
    proposal: &Proposal,
    author: ProposalAuthor,
    spent_micros: u64,
) -> Result<ProposalOutcome, EvalError> {
    let exports = trial.experiments.exports();
    // A profile is what its file would read back as: what runs, what is
    // written and what a promotion checks are then one definition.
    let mut proposal = proposal.clone();
    if let ProposedChange::Profile { profile } = &mut proposal.change {
        *profile = crate::profiles::normalized(profile.clone());
    }
    let proposal = &proposal;
    let body =
        serde_json::to_vec_pretty(proposal).map_err(|e| EvalError::Encoding(e.to_string()))?;
    let proposal_id = format!("proposal_{}", content_digest(&body).to_hex());
    // The same proposal made again is the same proposal: said, and nothing
    // tried twice.
    if exports.index().proposal(&proposal_id)?.is_some() {
        return Err(EvalError::Case(format!(
            "this proposal was made before, as {proposal_id}: oath eval proposals show it"
        )));
    }
    let dir = exports.root().join("proposals");
    std::fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
    let path = dir.join(format!("{proposal_id}.json"));
    std::fs::write(&path, &body).map_err(|e| io(&path, e))?;
    let now = exports.now();
    let mut entry = ProposalEntry {
        proposal_id: proposal_id.clone(),
        surface: proposal.change.surface(),
        author,
        experiment_id: None,
        spent_micros,
        created_at: now,
    };
    let refuse = |entry: ProposalEntry, why: String| -> Result<ProposalOutcome, EvalError> {
        let mut reason: String = why.chars().take(1_000).collect();
        if reason.is_empty() {
            reason = "refused".to_owned();
        }
        exports.index().record_proposal(
            &entry,
            Some(&ProposalDecisionEntry {
                proposal_id: entry.proposal_id.clone(),
                decision: ProposalDecision::Refused,
                reason: reason.clone(),
                decided_by: trial.by,
                decided_at: now,
            }),
        )?;
        Ok(ProposalOutcome {
            entry,
            refused: Some(reason),
            report: None,
            held_out_runs: 0,
        })
    };
    if let Err(why) = proposal.validate(&trial.shown.runs, &trial.shown.cases) {
        return refuse(entry, why);
    }
    let candidate = match proposal.change.apply(
        trial.baseline,
        &format!("{}-proposal-{}", trial.baseline.name, &proposal_id[9..21]),
    ) {
        Ok(candidate) => candidate,
        Err(why) => return refuse(entry, why),
    };
    if let ProposedChange::Profile { profile } = &proposal.change {
        let checked = crate::profiles::validate(profile).and_then(|()| {
            crate::profiles::Profiles::builtins()
                .with_overrides(&trial.baseline.profiles)
                .and_then(|p| p.with_overrides(std::slice::from_ref(profile)))
                .map(|_| ())
        });
        if let Err(why) = checked {
            return refuse(entry, why);
        }
    }
    let wanted: BTreeSet<&str> = proposal.cases.iter().map(String::as_str).collect();
    let search: Vec<EvalCase> = trial
        .search
        .iter()
        .filter(|c| wanted.is_empty() || wanted.contains(c.id.as_str()))
        .cloned()
        .collect();
    let manifest = match trial.experiments.plan(&ExperimentPlan {
        baseline: trial.baseline.clone(),
        candidate,
        hypothesis: Some(proposal.hypothesis.clone()),
        search: &search,
        held_out: trial.held_out,
        repetitions: 1,
        seed: trial.seed,
        ceiling_micros: None,
    }) {
        Ok(manifest) => manifest,
        Err(EvalError::Case(why)) => return refuse(entry, why),
        Err(other) => return Err(other),
    };
    let access = TraceAccess::new(trial.by).at(TraceVisibility::Full);
    let ran = trial.experiments.run(&manifest, &search, &access).await;
    // The experiment is kept before its first trial, so the proposal names
    // it whether or not its trials finished.
    if exports.index().experiment(manifest.id.as_str())?.is_some() {
        entry.experiment_id = Some(manifest.id.as_str().to_owned());
        exports.index().record_proposal(&entry, None)?;
    }
    let mut report = ran?;
    if !trial.held_out.is_empty() {
        let authority = HeldOutAuthority::for_run(
            trial.by,
            trial
                .held_out
                .iter()
                .map(|c| (c.id.clone(), c.version))
                .collect::<Vec<_>>(),
            format!("frozen trial of {proposal_id}"),
        );
        report = trial
            .experiments
            .run_held_out(
                &manifest.id,
                trial.held_out,
                &access.with_held_out(&authority),
            )
            .await?;
    }
    let held_out_runs = match &manifest.evaluation.held_out {
        Some(set) => held_out_runs(exports, &set.digest)?,
        None => 0,
    };
    Ok(ProposalOutcome {
        entry,
        refused: None,
        report: Some(report),
        held_out_runs,
    })
}

/// How many experiments have run the sealed held-out set whose digest is
/// `digest`: each run exposes it once more to whoever tunes against it.
///
/// # Errors
///
/// Returns what reading the evaluation directory returns.
pub fn held_out_runs(exports: &ExportDirectory, digest: &str) -> Result<u32, EvalError> {
    let mut runs = 0u32;
    for entry in exports
        .index()
        .search_experiments(&oath_store::eval::ExperimentSearch {
            held_out_run: Some(true),
            ..oath_store::eval::ExperimentSearch::default()
        })?
    {
        let id = ExperimentId::from_digest(
            entry
                .experiment_id
                .strip_prefix(ExperimentId::PREFIX)
                .unwrap_or(&entry.experiment_id),
        );
        if exports
            .load_experiment(&id)?
            .evaluation
            .held_out
            .is_some_and(|set| set.digest == digest)
        {
            runs += 1;
        }
    }
    Ok(runs)
}

/// Reject a tried proposal, with why: the person's decision, once. One
/// whose experiment was promoted is the person's already, and is not
/// rejected.
///
/// # Errors
///
/// Returns [`EvalError::NotFound`] for a proposal not kept here, and
/// [`EvalError::Case`] for one decided or promoted already.
pub fn reject(
    exports: &ExportDirectory,
    proposal_id: &str,
    reason: &str,
    by: PrincipalId,
) -> Result<(), EvalError> {
    let (entry, decision) = exports
        .index()
        .proposal(proposal_id)?
        .ok_or(EvalError::NotFound)?;
    if decision.is_some() {
        return Err(EvalError::Case(format!(
            "{proposal_id} was decided already"
        )));
    }
    if let Some(experiment) = &entry.experiment_id
        && !exports.index().promotions(Some(experiment))?.is_empty()
    {
        return Err(EvalError::Case(format!(
            "{proposal_id}'s experiment was promoted, so it is not rejected"
        )));
    }
    let reason = reason.trim();
    if reason.is_empty() || reason.len() > 1_024 {
        return Err(EvalError::Case(
            "a rejection says why, in at most a kibibyte".to_owned(),
        ));
    }
    exports.index().decide_proposal(&ProposalDecisionEntry {
        proposal_id: proposal_id.to_owned(),
        decision: ProposalDecision::Rejected,
        reason: reason.to_owned(),
        decided_by: by,
        decided_at: exports.now(),
    })?;
    Ok(())
}

/// A proposal's body.
///
/// # Errors
///
/// Returns [`EvalError::NotFound`] for one not kept here.
pub fn load(exports: &ExportDirectory, proposal_id: &str) -> Result<Proposal, EvalError> {
    if !proposal_id.starts_with("proposal_")
        || !proposal_id[9..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(EvalError::NotFound);
    }
    let path = exports
        .root()
        .join("proposals")
        .join(format!("{proposal_id}.json"));
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(EvalError::NotFound),
        Err(e) => return Err(io(&path, e)),
    };
    serde_json::from_slice(&bytes).map_err(|e| EvalError::Encoding(e.to_string()))
}

/// Run the proposer and submit what it proposes.
///
/// # Errors
///
/// As [`submit`]. A proposer that fails, or answers with something that is
/// not a proposal, is said in the error, with what it cost.
pub async fn propose(
    trial: &Trial<'_>,
    agent: &EvalAgent,
    profiles: &[oath_core::agent::ProfileDefinition],
    policy: &HarnessPolicy,
    clock: Arc<dyn Clock>,
) -> Result<ProposalOutcome, EvalError> {
    let exports = trial.experiments.exports();
    let stamp = content_digest(exports.now().to_rfc3339().as_bytes()).to_hex();
    let root = exports.root().join("proposer").join(&stamp[..16]);
    let shown = prepare_workspace(
        &root.join("workspace"),
        exports,
        trial.search,
        policy,
        profiles,
    )?;
    let ran = run_proposer(&root, agent, &clock).await;
    let spent = match &ran {
        Ok((_, spent)) | Err((_, spent)) => *spent,
    };
    let parsed = ran.and_then(|(answer, spent)| parse(&answer).map_err(|why| (why, spent)));
    // Every run is counted against the budget, one that proposed nothing
    // included: under the proposal it made, or under its own run.
    let subject = match &parsed {
        Ok(proposal) => serde_json::to_vec_pretty(proposal)
            .map(|body| format!("proposal_{}", content_digest(&body).to_hex()))
            .unwrap_or_default(),
        Err(_) => format!("proposer-run_{}", &stamp[..16]),
    };
    exports
        .index()
        .record_spending(&oath_core::eval::EvaluationSpendEntry {
            purpose: oath_core::eval::SpendPurpose::Proposal,
            subject,
            spent_micros: spent,
            spent_at: exports.now(),
        })?;
    let proposal = parsed.map_err(|(why, spent)| {
        EvalError::Case(format!(
            "the proposer proposed nothing ({spent} micro-units spent): {why}"
        ))
    })?;
    submit(
        &Trial {
            shown: &shown,
            ..*trial
        },
        &proposal,
        ProposalAuthor::Proposer,
        spent,
    )
    .await
}
