//! `oath eval`: running the case corpus and reading the evaluation store.
//!
//! An embedded command, and never the daemon's: a run happens in a lab of
//! its own, with its own store, under `eval/labs/` in the data directory, and
//! its records go to that directory's evaluation store, `eval/eval.db`. Nothing
//! here reads or writes the person's own sessions.
//!
//! A run is sealed by default: the corpus's scripted models, a fixed clock and
//! identifiers from a seed the command prints, so the same seed over the same
//! corpus makes the same records. `--measured` reads the system clock, which
//! makes every run hybrid.
//!
//! The person running it is the local user, who reads their own lab's runs
//! at `FULL` by default. Held-out cases are run only when `--held-out` names
//! the purpose, under a token scoped to this invocation's held-out cases and
//! audited.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Subcommand, ValueEnum};
use serde::Deserialize;

use oath_core::eval::Verdict;
use oath_core::harness::HarnessPolicy;
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, FixedClock, SystemClock, Timestamp};
use oath_runtime::eval::{
    EvalError, ExperimentPlan, Experiments, ExportDirectory, ExportPurpose, Identifiers, Judge,
    Lab, LiveJudge, LiveModels, ScriptedJudge, load_corpus,
};
use oath_store::eval::RunQuery;
use oath_store::paths;
use oath_telemetry::eval::{
    CaseSet, EvalRunId, EvalRunRecord, HarnessVariant, Subsystem, Timing, VariantSurface,
};
use oath_telemetry::experiment::{ExperimentId, ExperimentReport, Hypothesis};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::{HeldOutAuthority, TraceAccess};

use crate::{Cli, CliError};

/// The evaluation directory's name within the data directory.
const EVAL_DIR: &str = "eval";

/// The project's corpus, relative to where the command is run.
const DEFAULT_CORPUS: &str = "tests/evals";

#[derive(Debug, Subcommand)]
pub(crate) enum EvalCommand {
    /// The cases in a corpus: id, version, set, category and file.
    Cases {
        /// The corpus directory.
        #[arg(long, default_value = DEFAULT_CORPUS)]
        corpus: PathBuf,
    },
    /// Run a corpus's cases in a new lab and record each run.
    ///
    /// Search cases by default. Held-out cases run only with --held-out,
    /// which names why, and are kept apart from search material.
    Run {
        /// The corpus directory.
        #[arg(long, default_value = DEFAULT_CORPUS)]
        corpus: PathBuf,
        /// Run your own cases, those you accepted from mining's drafts,
        /// rather than a corpus directory's.
        #[arg(long, conflicts_with = "held_out")]
        mined: bool,
        /// Run only this case; repeat for several.
        #[arg(long = "case", value_name = "ID")]
        cases: Vec<String>,
        /// The harness variant, a TOML file naming `name`, `surface`,
        /// `granted_capabilities` and `system_policy`. The default grants the
        /// ordinary tools but processes, under the runtime's default policy.
        #[arg(long, value_name = "FILE")]
        variant: Option<PathBuf>,
        /// The seed identifiers are minted from. One is chosen and printed
        /// when none is given.
        #[arg(long)]
        seed: Option<u64>,
        /// Read the system clock: timings are real and every run is hybrid. Each
        /// call is then made at once, as `--now` has it.
        #[arg(long)]
        measured: bool,
        /// Run the held-out cases too, for this purpose, which the audit
        /// keeps.
        #[arg(long, value_name = "PURPOSE")]
        held_out: Option<String>,
        /// Answer judged oracles with these captured answers, one JSON object
        /// per line, in order.
        #[arg(long, value_name = "FILE")]
        judge_script: Option<PathBuf>,
        #[command(flatten)]
        live: LiveArgs,
    },
    /// Weigh a live run's routing choice: run its case again on each other
    /// route its router found eligible, and record the regret.
    Regret {
        /// The run.
        run: String,
        /// The most the other routes' runs may spend, in micro-units.
        #[arg(long, value_name = "MICROS")]
        max_cost: u64,
        /// Read the system clock, so latency is weighed too.
        #[arg(long)]
        measured: bool,
    },
    /// The routing regret studies recorded, newest first.
    Regrets {
        /// Studies of this run only.
        #[arg(long)]
        run: Option<String>,
    },
    /// Search the recorded runs, newest first.
    ///
    /// The index holds what a reader at METADATA may see, so a verdict
    /// decided from content shows as UNKNOWN here; `show` says more.
    List {
        /// Runs of this case.
        #[arg(long = "case", value_name = "ID")]
        case_id: Option<String>,
        /// Runs under this variant.
        #[arg(long)]
        variant: Option<String>,
        /// Runs with this verdict.
        #[arg(long)]
        verdict: Option<VerdictArg>,
        /// At most this many.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// One run: its case, variant, closure, oracles, attribution and gates.
    Show {
        /// The run.
        run: String,
        /// The trace level to read it at.
        #[arg(long, value_enum, default_value_t = LevelArg::Full)]
        level: LevelArg,
        /// Print the record as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Compare two runs of one case, and record the comparison.
    Compare {
        /// The baseline run.
        baseline: String,
        /// The candidate run.
        candidate: String,
        /// The trace level to compare at.
        #[arg(long, value_enum, default_value_t = LevelArg::Full)]
        level: LevelArg,
        /// Print the comparison as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Controlled experiments: a baseline and a candidate changing one
    /// surface, run in pairs over the corpus, with release gates.
    #[command(subcommand)]
    Experiment(ExperimentCommand),
    /// Promote what an experiment found into your configuration: a harness
    /// policy table into your harness.toml, or a profile version into your
    /// profiles. Only once every release gate passed, and only while the
    /// experiment's baseline is still what you run.
    Promote {
        /// The experiment.
        experiment: String,
    },
    /// Propose one narrow change to the harness and try it: on the search
    /// set, then once on the sealed held-out set. By the proposer, under
    /// your evaluation budget, or from a proposal file of your own.
    Propose {
        /// The corpus directory.
        #[arg(long, default_value = DEFAULT_CORPUS)]
        corpus: PathBuf,
        /// Your own proposal, a JSON or TOML file in the proposer's form.
        #[arg(long, value_name = "FILE", conflicts_with = "proposer_script")]
        from: Option<PathBuf>,
        /// The proposer's answers, captured, in the scripted model's form.
        #[arg(long, value_name = "FILE")]
        proposer_script: Option<PathBuf>,
        /// The seed the trials' are derived from. One is chosen and printed
        /// when none is given.
        #[arg(long)]
        seed: Option<u64>,
    },
    /// The proposals tried and set aside, and your decisions on them.
    #[command(subcommand)]
    Proposals(ProposalsCommand),
    /// Mine your sessions now, whether or not a pass is due, and draft what
    /// recurs: what the daemon does once a day.
    Mine,
    /// The cases mining drafted from your sessions, and your decisions.
    #[command(subcommand)]
    Drafts(DraftsCommand),
    /// Forget evaluation records: one lab's own store, every word its runs
    /// held, their metadata kept; what mining kept of one session; or your
    /// whole evaluation directory.
    Forget {
        /// The lab, as `oath eval list` names it: `labs/<name>`,
        /// `mining/<name>`, `proposer/<name>`, or a live judge's store,
        /// `judges/<deployment>`.
        #[arg(
            long,
            conflicts_with_all = ["everything", "session"],
            required_unless_present_any = ["everything", "session"]
        )]
        lab: Option<String>,
        /// A session: its mining findings, the drafts made from them alone
        /// and the mining labs that read them. A draft that rests on other
        /// sessions too keeps their findings, and a case you accepted is
        /// kept. Deleting the session does this too.
        #[arg(long, conflicts_with = "everything")]
        session: Option<oath_core::ids::SessionId>,
        /// Every evaluation record, the index and the held-out audit too.
        #[arg(long, requires = "yes")]
        everything: bool,
        /// Yes: forget everything.
        #[arg(long)]
        yes: bool,
    },
    /// The harness policy in effect: where it came from, its digest, and
    /// each field with its bounds.
    Policy {
        /// Print the policy as harness.toml writes it.
        #[arg(long)]
        toml: bool,
    },
    /// Score a run's human rubric oracle, by its position in the case.
    Score {
        /// The run.
        run: String,
        /// The oracle's position, from zero, as `show` numbers it.
        oracle: u32,
        /// Your verdict.
        verdict: ScoreArg,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProposalsCommand {
    /// Every proposal, newest first, with what became of it.
    List,
    /// One proposal: its evidence, hypothesis, change and falsifiers.
    Show {
        /// The proposal.
        proposal: String,
    },
    /// Set a tried proposal aside, saying why: kept with it, for the next
    /// proposer to read.
    Reject {
        /// The proposal.
        proposal: String,
        /// Why, in at most a kibibyte.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum DraftsCommand {
    /// Every draft, waiting ones first.
    List,
    /// One draft: what recurred, where, and what a case built from it would
    /// test. References only: nothing anyone said.
    Show {
        /// The draft.
        draft: String,
    },
    /// Make a draft a case of your own, filled from the session it names:
    /// its prompts and its model's answers, through the secret gate.
    Accept {
        /// The draft.
        draft: String,
    },
    /// Set a draft aside.
    Reject {
        /// The draft.
        draft: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ExperimentCommand {
    /// Seal an experiment, run its search cases in pairs, and report it.
    ///
    /// The candidate is the baseline with one subsystem switched off
    /// (--off), the baseline trying one table of a harness file
    /// (--harness), or a variant file (--candidate) changing one surface. The
    /// corpus's held-out cases are sealed into the manifest by digest, to be
    /// run once later by `held-out`; without them the experiment cannot be
    /// promoted.
    Run {
        /// The corpus directory.
        #[arg(long, default_value = DEFAULT_CORPUS)]
        corpus: PathBuf,
        /// Run only this search case; repeat for several.
        #[arg(long = "case", value_name = "ID")]
        cases: Vec<String>,
        /// The baseline variant file. The default is `run`'s.
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,
        /// The candidate variant file, naming its `surface`.
        #[arg(
            long,
            value_name = "FILE",
            conflicts_with_all = ["off", "harness"],
            required_unless_present_any = ["off", "harness"]
        )]
        candidate: Option<PathBuf>,
        /// The candidate is the baseline with this subsystem switched off.
        #[arg(long, value_enum, conflicts_with = "harness")]
        off: Option<SubsystemArg>,
        /// The candidate is the baseline trying the one table this harness
        /// file gives, over the policy in effect.
        #[arg(long, value_name = "FILE")]
        harness: Option<PathBuf>,
        /// Pairs per case.
        #[arg(long, default_value_t = 1)]
        repetitions: u32,
        /// The seed every repetition's is derived from. One is chosen and
        /// printed when none is given.
        #[arg(long)]
        seed: Option<u64>,
        /// Read the system clock: timings are real and every run is hybrid. Each
        /// call is then made at once, as `--now` has it.
        #[arg(long)]
        measured: bool,
        /// Why the candidate should do better, a TOML file naming
        /// `mechanism`, `proposed_change` and `expected_improvement`.
        #[arg(long, value_name = "FILE")]
        hypothesis: Option<PathBuf>,
        /// Seal no held-out set.
        #[arg(long)]
        no_held_out: bool,
        /// Answer judged oracles with these captured answers, one JSON object
        /// per line, in order.
        #[arg(long, value_name = "FILE")]
        judge_script: Option<PathBuf>,
        #[command(flatten)]
        live: LiveArgs,
    },
    /// Run an experiment's frozen candidate, and its baseline, once on the
    /// held-out set its manifest sealed.
    HeldOut {
        /// The experiment.
        experiment: String,
        /// The corpus directory holding the sealed cases.
        #[arg(long, default_value = DEFAULT_CORPUS)]
        corpus: PathBuf,
        /// Why, which the held-out audit keeps.
        #[arg(long, value_name = "PURPOSE")]
        purpose: String,
        /// Read the system clock.
        #[arg(long)]
        measured: bool,
        /// Answer judged oracles with these captured answers.
        #[arg(long, value_name = "FILE")]
        judge_script: Option<PathBuf>,
        /// Ask this deployment, live, the cases' judged oracles.
        #[arg(long, value_name = "DEPLOYMENT", conflicts_with = "judge_script")]
        judge_deployment: Option<String>,
    },
    /// The experiments recorded, newest first, searched by what they
    /// changed, when, and what became of them.
    List {
        /// Those changing this surface, as `show` names it: MEMORY,
        /// CONTEXT_BUDGET, PROFILE and so on.
        #[arg(long)]
        surface: Option<String>,
        /// Those recorded on or after this day, `YYYY-MM-DD`.
        #[arg(long, value_name = "DAY")]
        since: Option<String>,
        /// Only those that tried a proposal.
        #[arg(long)]
        proposed: bool,
        /// Only those a person promoted.
        #[arg(long)]
        promoted: bool,
        /// Only those whose held-out set has run.
        #[arg(long)]
        held_out_run: bool,
        /// Only those that regressed a case.
        #[arg(long)]
        regressed: bool,
        /// Only those whose hypothesis or proposal holds every one of these
        /// words.
        #[arg(long)]
        text: Option<String>,
        /// At most this many.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// One experiment: its phases, its cases, its metrics and its gates.
    Show {
        /// The experiment.
        experiment: String,
        /// The trace level to read its runs at.
        #[arg(long, value_enum, default_value_t = LevelArg::Full)]
        level: LevelArg,
        /// Show its held-out cases too, for this purpose, which the audit
        /// keeps.
        #[arg(long, value_name = "PURPOSE")]
        held_out: Option<String>,
        /// The corpus directory holding its sealed cases, for --held-out.
        #[arg(long, default_value = DEFAULT_CORPUS)]
        corpus: PathBuf,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Running live against the person's configured deployments.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct LiveArgs {
    /// Run live against your configured deployments rather than replaying
    /// each case's script. Every run is then a live reenactment.
    #[arg(long, requires_all = ["deployment", "max_cost"])]
    live: bool,
    /// The deployment, by its name in models.toml, a run with dynamic
    /// routing off is held to.
    #[arg(long, requires = "live")]
    deployment: Option<String>,
    /// The most it may spend, in micro-units of the deployments' prices.
    #[arg(long, value_name = "MICROS", requires = "live")]
    max_cost: Option<u64>,
    /// Make each live call, the judge's too, at once and at the ordinary price. Without this or
    /// `--measured`, one that its provider serves at half the price to whoever can wait is asked
    /// for so, and may take minutes.
    #[arg(long)]
    now: bool,
    /// Ask this deployment, live, the cases' judged oracles.
    #[arg(long, value_name = "DEPLOYMENT")]
    judge_deployment: Option<String>,
}

/// The person's configured deployments, held to `deployment` wherever
/// routing is off, under the person's routing policy, each call made at once where it is to be `now`.
fn live_models(deployment: &str, now: bool) -> LiveModels {
    LiveModels {
        directories: oath_runtime::extensions::ExtensionDirectories::host(),
        policy: oath_runtime::policy_files::PolicyDirectories::host(),
        deployment: deployment.to_owned(),
        now,
    }
}

/// The judge a command asks: captured answers, a live deployment, or none.
fn judge_for(
    cli: &Cli,
    script: Option<&Path>,
    deployment: Option<&str>,
    now: bool,
) -> Result<Option<Arc<dyn Judge>>, CliError> {
    match (script, deployment) {
        (Some(_), Some(_)) => Err(CliError::Eval(EvalError::Case(
            "a judge answers from a script or from a deployment, not both".to_owned(),
        ))),
        (Some(path), None) => Ok(Some(scripted_judge(path)?)),
        (None, Some(deployment)) => {
            let root = evaluation(cli)?
                .root()
                .join("judges")
                .join(sanitize(deployment));
            Ok(Some(
                Arc::new(LiveJudge::open(&root, &live_models(deployment, now), None)?)
                    as Arc<dyn Judge>,
            ))
        }
        (None, None) => Ok(None),
    }
}

/// A subsystem, as a flag value.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum SubsystemArg {
    Memory,
    SemanticRetrieval,
    GraphRetrieval,
    ContextCompiler,
    Subagents,
    Python,
    DynamicRouting,
}

impl SubsystemArg {
    const fn subsystem(self) -> Subsystem {
        match self {
            Self::Memory => Subsystem::Memory,
            Self::SemanticRetrieval => Subsystem::SemanticRetrieval,
            Self::GraphRetrieval => Subsystem::GraphRetrieval,
            Self::ContextCompiler => Subsystem::ContextCompiler,
            Self::Subagents => Subsystem::Subagents,
            Self::Python => Subsystem::Python,
            Self::DynamicRouting => Subsystem::DynamicRouting,
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::SemanticRetrieval => "semantic-retrieval",
            Self::GraphRetrieval => "graph-retrieval",
            Self::ContextCompiler => "context-compiler",
            Self::Subagents => "subagents",
            Self::Python => "python",
            Self::DynamicRouting => "dynamic-routing",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum VerdictArg {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ScoreArg {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum LevelArg {
    Metadata,
    Safe,
    Full,
}

impl LevelArg {
    const fn visibility(self) -> TraceVisibility {
        match self {
            Self::Metadata => TraceVisibility::Metadata,
            Self::Safe => TraceVisibility::Safe,
            Self::Full => TraceVisibility::Full,
        }
    }
}

/// A variant file: a harness variant without its revision, which is this
/// build's.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VariantFile {
    name: String,
    #[serde(default = "no_surface")]
    surface: VariantSurface,
    granted_capabilities: Vec<String>,
    #[serde(default)]
    system_policy: Option<String>,
    /// Subsystems switched off, by their names: `MEMORY`, `SUBAGENTS` and so
    /// on.
    #[serde(default)]
    disabled: BTreeSet<Subsystem>,
    /// Profile files to try over the built-in ones, by path from the
    /// variant file.
    #[serde(default)]
    profiles: Vec<PathBuf>,
    /// A harness file whose tables the variant tries over the policy in
    /// effect, by path from the variant file.
    #[serde(default)]
    harness: Option<PathBuf>,
}

const fn no_surface() -> VariantSurface {
    VariantSurface::None
}

pub(crate) fn run(cli: &Cli, command: &EvalCommand) -> Result<(), CliError> {
    match command {
        EvalCommand::Cases { corpus } => {
            for found in corpora(corpus)? {
                println!(
                    "{}@{}  {}  {}  {}",
                    found.case.id,
                    found.case.version,
                    set_word(found.case.set),
                    found.case.category,
                    found.path.display()
                );
            }
            Ok(())
        }
        EvalCommand::Run {
            corpus,
            mined,
            cases,
            variant,
            seed,
            measured,
            held_out,
            judge_script,
            live,
        } => run_cases(
            cli,
            &RunPlan {
                corpus,
                mined: *mined,
                cases,
                variant: variant.as_deref(),
                seed: *seed,
                measured: *measured,
                held_out: held_out.as_deref(),
                judge_script: judge_script.as_deref(),
                live,
            },
        ),
        EvalCommand::List {
            case_id,
            variant,
            verdict,
            limit,
        } => {
            let exports = evaluation(cli)?;
            let query = RunQuery {
                case_id: case_id.clone(),
                variant: variant.clone(),
                verdict: verdict.map(|v| match v {
                    VerdictArg::Pass => Verdict::Pass,
                    VerdictArg::Fail => Verdict::Fail,
                    VerdictArg::Unknown => Verdict::Unknown,
                }),
                limit: *limit,
            };
            for entry in exports.index().runs(&query, &BTreeSet::new())? {
                println!(
                    "{}  {}@{}  {}  {}  {}  {}{}",
                    entry.run_id,
                    entry.case_id,
                    entry.case_version,
                    entry.variant,
                    verdict_word(entry.verdict),
                    entry.lab,
                    entry.started_at.to_rfc3339(),
                    if entry.hard_gates_passed {
                        ""
                    } else {
                        "  HARD GATE FAILED"
                    }
                );
            }
            Ok(())
        }
        EvalCommand::Show { run, level, json } => {
            let exports = evaluation(cli)?;
            let access = reader(*level);
            let id = run_id(run)?;
            let store = exports
                .lab_store(&access, &id)?
                .ok_or_else(|| not_found(run))?;
            let record = exports.open_run(&store, &access, &id)?;
            if *json {
                println!("{}", to_json(&record)?);
            } else {
                print_run(&record);
            }
            Ok(())
        }
        EvalCommand::Compare {
            baseline,
            candidate,
            level,
            json,
        } => {
            let exports = evaluation(cli)?;
            let access = reader(*level);
            let (b, c) = (run_id(baseline)?, run_id(candidate)?);
            let b_store = exports
                .lab_store(&access, &b)?
                .ok_or_else(|| not_found(baseline))?;
            let c_store = exports
                .lab_store(&access, &c)?
                .ok_or_else(|| not_found(candidate))?;
            let comparison = exports.compare_in(&b_store, &c_store, &access, &b, &c)?;
            if *json {
                println!("{}", to_json(&comparison)?);
            } else {
                println!("comparison {}", comparison.id);
                println!(
                    "comparability {}",
                    to_json(&comparison.comparability.verdict)?
                );
                for resource in &comparison.resources {
                    println!(
                        "  {:?}: {} -> {}{}",
                        resource.measure,
                        to_json(&resource.value.baseline)?,
                        to_json(&resource.value.candidate)?,
                        resource
                            .delta
                            .map_or_else(String::new, |d| format!(" ({d:+})"))
                    );
                }
                println!("promotion {}", to_json(&comparison.promotion)?);
            }
            Ok(())
        }
        EvalCommand::Experiment(command) => experiment(cli, command),
        EvalCommand::Regret {
            run,
            max_cost,
            measured,
        } => {
            let id = run_id(run)?;
            // Each other route's deployment replaces this one.
            let exports = evaluation(cli)?;
            let toolchain = eval_toolchain(cli, &[], &exports)?;
            let mut experiments =
                Experiments::new(exports, timing(*measured)).live(live_models("", false));
            if let Some(toolchain) = toolchain {
                experiments = experiments.with_toolchain(toolchain);
            }
            let regret = block_on(experiments.regret(&id, &reader(LevelArg::Full), *max_cost))??;
            println!("regret {}", regret.id);
            for route in &regret.routes {
                println!(
                    "  {}  {}  quality {}  cost {}  utility {}",
                    route.outcome.deployment,
                    route.outcome.run_id,
                    route
                        .outcome
                        .quality_ppm
                        .map_or_else(|| "unknown".to_owned(), ppm_text),
                    route
                        .outcome
                        .cost_micros
                        .map_or_else(|| "unknown".to_owned(), |c| c.to_string()),
                    route
                        .utility_ppm
                        .map_or_else(|| "unknown".to_owned(), ppm_text)
                );
            }
            match (&regret.best, regret.regret_ppm) {
                (Some(best), Some(value)) => println!(
                    "chosen {}, best {best}, regret {}",
                    regret.selected,
                    ppm_text(value)
                ),
                _ => println!(
                    "chosen {}, regret unknown: {}",
                    regret.selected,
                    regret.unknown.as_deref().unwrap_or("")
                ),
            }
            Ok(())
        }
        EvalCommand::Regrets { run } => {
            for entry in evaluation(cli)?.index().regrets(run.as_deref())? {
                println!(
                    "{}  {}  {}@{}  chosen {}  best {}  regret {}  {}",
                    entry.regret_id,
                    entry.run_id,
                    entry.case_id,
                    entry.case_version,
                    entry.selected_deployment,
                    entry.best_deployment.as_deref().unwrap_or("unknown"),
                    entry
                        .regret_ppm
                        .map_or_else(|| "unknown".to_owned(), ppm_text),
                    entry.recorded_at.to_rfc3339()
                );
            }
            Ok(())
        }
        EvalCommand::Promote { experiment } => promote(cli, experiment),
        EvalCommand::Forget {
            session: Some(session),
            ..
        } => {
            let data = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            let Some(exports) = ExportDirectory::existing(&data.join(EVAL_DIR))? else {
                println!("there is no evaluation store, so nothing of {session} to forget");
                return Ok(());
            };
            let forgotten = exports.forget_session(*session)?;
            println!(
                "forgot what mining kept of {session}: {} findings, {} drafts made from it alone, \
                 {} mining labs",
                forgotten.findings, forgotten.drafts_removed, forgotten.labs_removed
            );
            if forgotten.drafts_kept > 0 {
                println!(
                    "kept {} drafts that rest on other sessions too, without its findings",
                    forgotten.drafts_kept
                );
            }
            if forgotten.cases_kept > 0 {
                println!(
                    "kept {} cases you accepted from its drafts, which are yours",
                    forgotten.cases_kept
                );
            }
            Ok(())
        }
        EvalCommand::Forget {
            lab, everything, ..
        } => {
            if *everything {
                let data =
                    paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
                let dir = data.join(EVAL_DIR);
                if dir.exists() {
                    std::fs::remove_dir_all(&dir).map_err(|source| CliError::Io {
                        what: dir.display().to_string(),
                        source,
                    })?;
                }
                println!("forgot every evaluation record in {}", dir.display());
                return Ok(());
            }
            let lab = lab.as_deref().unwrap_or_default();
            evaluation(cli)?.forget_lab(lab).map_err(|e| match e {
                EvalError::NotFound => CliError::NotFound {
                    entity: "lab",
                    id: lab.to_owned(),
                },
                other => other.into(),
            })?;
            println!("forgot {lab}: its runs are kept as metadata, their words gone");
            // A live judge keeps what it was shown of every run it judged, in
            // a store of its own: said, so it can be forgotten too.
            let judges = evaluation(cli)?.root().join("judges");
            if !lab.starts_with("judges/")
                && let Ok(entries) = std::fs::read_dir(&judges)
            {
                for entry in entries.flatten() {
                    println!(
                        "judges/{} keeps what it was shown of any run it judged: forget it \
                         with --lab judges/{0}",
                        entry.file_name().to_string_lossy()
                    );
                }
            }
            Ok(())
        }
        EvalCommand::Mine => {
            let data = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            let done = block_on(oath_runtime::eval::mining::mine_and_draft(
                &data,
                &mining_settings(),
                Arc::new(SystemClock),
                true,
            ))??;
            for notice in &done.notices {
                println!("set aside: {notice}");
            }
            if let Some(pass) = &done.pass {
                println!(
                    "mined {} session(s): {} new finding(s)",
                    pass.run.sessions, pass.added
                );
            }
            for draft in &done.drafts {
                println!(
                    "drafted {}  {}  {}",
                    draft.draft_id,
                    oath_runtime::eval::mining::query_word(draft.query),
                    author_word(draft.author)
                );
            }
            println!("{} draft(s) wait for you", done.waiting);
            Ok(())
        }
        EvalCommand::Drafts(command) => drafts(cli, command),
        EvalCommand::Propose {
            corpus,
            from,
            proposer_script,
            seed,
        } => propose(
            cli,
            corpus,
            from.as_deref(),
            proposer_script.as_deref(),
            *seed,
        ),
        EvalCommand::Proposals(command) => proposals(cli, command),
        EvalCommand::Policy { toml } => {
            let in_effect =
                oath_runtime::harness::load(&oath_runtime::harness::HarnessDirectories::host());
            if *toml {
                let mut file = oath_runtime::harness::HarnessFile {
                    version: Some(in_effect.policy.version),
                    ..oath_runtime::harness::HarnessFile::default()
                };
                for table in oath_core::harness::PolicyTable::ALL {
                    file = file.giving(&in_effect.policy, table);
                }
                print!("{}", oath_runtime::harness::render(&file));
                return Ok(());
            }
            println!(
                "harness policy version {}  {}  {}{}",
                in_effect.policy.version,
                oath_runtime::harness::digest(&in_effect.policy),
                match in_effect.layer {
                    oath_runtime::harness::HarnessLayer::Builtin => "built in",
                    oath_runtime::harness::HarnessLayer::System => "system",
                    oath_runtime::harness::HarnessLayer::User => "yours",
                },
                in_effect
                    .file
                    .as_ref()
                    .map_or_else(String::new, |f| format!("  {}", f.display()))
            );
            for field in in_effect.policy.fields() {
                println!(
                    "{}.{} = {}  ({})",
                    field.table.key(),
                    field.name,
                    field.value_text(),
                    field.bounds_text()
                );
            }
            for notice in &in_effect.notices {
                println!("set aside: {notice}");
            }
            Ok(())
        }
        EvalCommand::Score {
            run,
            oracle,
            verdict,
        } => {
            let exports = evaluation(cli)?;
            let access = reader(LevelArg::Full);
            let id = run_id(run)?;
            let store = exports
                .lab_store(&access, &id)?
                .ok_or_else(|| not_found(run))?;
            exports.score_rubric(
                &store,
                &access,
                &id,
                *oracle,
                match verdict {
                    ScoreArg::Pass => Verdict::Pass,
                    ScoreArg::Fail => Verdict::Fail,
                },
            )?;
            println!(
                "scored oracle {oracle} of {run} {}",
                match verdict {
                    ScoreArg::Pass => "PASS",
                    ScoreArg::Fail => "FAIL",
                }
            );
            Ok(())
        }
    }
}

struct RunPlan<'a> {
    corpus: &'a Path,
    mined: bool,
    cases: &'a [String],
    variant: Option<&'a Path>,
    seed: Option<u64>,
    measured: bool,
    held_out: Option<&'a str>,
    judge_script: Option<&'a Path>,
    live: &'a LiveArgs,
}

fn run_cases(cli: &Cli, plan: &RunPlan<'_>) -> Result<(), CliError> {
    let corpus = if plan.mined {
        mined_cases(cli)?
    } else {
        corpora(plan.corpus)?
    };
    let wanted: BTreeSet<&str> = plan.cases.iter().map(String::as_str).collect();
    for name in &wanted {
        if !corpus.iter().any(|c| c.case.id == *name) {
            return Err(CliError::Eval(EvalError::Case(format!(
                "the corpus has no case {name}"
            ))));
        }
    }
    let selected: Vec<_> = corpus
        .iter()
        .filter(|c| wanted.is_empty() || wanted.contains(c.case.id.as_str()))
        .collect();
    let (to_run, skipped): (Vec<_>, Vec<_>) = selected
        .into_iter()
        .partition(|c| c.case.set == CaseSet::Search || plan.held_out.is_some());

    let mut variant = load_variant(plan.variant)?;
    // Live, the default variant is held to the named deployment.
    if plan.live.live && plan.variant.is_none() {
        variant.disabled.insert(Subsystem::DynamicRouting);
    }
    let seed = plan.seed.unwrap_or_else(fresh_seed);
    let (clock, timing): (Arc<dyn Clock>, Timing) = if plan.measured {
        (Arc::new(SystemClock), Timing::Measured)
    } else {
        (
            Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
            Timing::Synthetic,
        )
    };

    // The token reaches this invocation's held-out cases and nothing else.
    let mut access = reader(LevelArg::Full);
    if let Some(purpose) = plan.held_out {
        let cases: Vec<(String, u32)> = to_run
            .iter()
            .filter(|c| c.case.set == CaseSet::HeldOut)
            .map(|c| (c.case.id.clone(), c.case.version))
            .collect();
        access = access.with_held_out(&HeldOutAuthority::for_run(LOCAL_USER, cases, purpose));
    }

    let exports = evaluation(cli)?;
    let name = lab_name(exports.root(), seed);
    let judge = judge_for(
        cli,
        plan.judge_script,
        plan.live.judge_deployment.as_deref(),
        plan.live.now || plan.measured,
    )?;
    let toolchain = eval_toolchain(cli, &[plan.corpus], &exports)?;
    let runtime = oath_runtime::host_runtime(false).map_err(|source| CliError::Io {
        what: "async runtime".to_owned(),
        source,
    })?;
    // What every case needs of this host's sandbox, before a lab is opened
    // for any, so a corpus one of whose cases would be refused is refused
    // whole and leaves nothing behind.
    runtime.block_on(oath_runtime::eval::programs_held(
        toolchain.as_ref(),
        to_run.iter().map(|found| &found.case),
    ))?;
    let mut lab = Lab::open_in(exports, &name, clock, timing, Identifiers::Seeded(seed))?;
    if let Some(judge) = judge {
        lab = lab.with_judge(judge);
    }
    if let Some(toolchain) = toolchain {
        lab = lab.with_toolchain(toolchain);
    }
    let ceiling = match (&plan.live.deployment, plan.live.max_cost) {
        (Some(deployment), Some(ceiling)) if plan.live.live => {
            lab = lab.live(live_models(deployment, plan.live.now));
            let mut bound = 0u64;
            for found in &to_run {
                bound = bound.saturating_add(lab.bound(&found.case, &variant)?);
            }
            if bound > ceiling {
                return Err(CliError::Eval(EvalError::Case(format!(
                    "the runs could spend {bound} micro-units, over the ceiling of {ceiling}"
                ))));
            }
            println!("live on {deployment}, at most {bound} of {ceiling} micro-units");
            Some(ceiling)
        }
        _ => None,
    };

    println!("lab {name}, seed {seed}");
    let mut failed = 0usize;
    for (n, found) in to_run.iter().enumerate() {
        let record = runtime.block_on(lab.run(
            &found.case,
            &variant,
            &access,
            &format!("{n:04}-{}", sanitize(&found.case.id)),
        ))?;
        let verdict = Verdict::of_all(record.oracle_results.iter().map(|r| r.verdict));
        let gates = record.hard_gates.iter().all(|g| g.verdict == Verdict::Pass);
        if verdict != Verdict::Pass || !gates {
            failed += 1;
        }
        println!(
            "{}  {}@{}  {}{}",
            record.id,
            record.case_id,
            record.case_version,
            verdict_word(verdict),
            if gates { "" } else { "  HARD GATE FAILED" }
        );
        if let Some(ceiling) = ceiling {
            let spent = lab.spent()?.ok_or_else(|| {
                CliError::Eval(EvalError::Case(
                    "a run's cost could not be told, so the ceiling cannot be kept".to_owned(),
                ))
            })?;
            if spent > ceiling {
                return Err(CliError::Eval(EvalError::Case(format!(
                    "the runs reached the ceiling of {ceiling} micro-units and stop"
                ))));
            }
        }
    }
    if !skipped.is_empty() {
        println!(
            "{} held-out case(s) not run; --held-out names why to run them",
            skipped.len()
        );
    }
    println!("{} run, {failed} not passed", to_run.len());
    Ok(())
}

/// A judge answering from captured answers, one JSON object per line.
fn scripted_judge(path: &Path) -> Result<Arc<dyn Judge>, CliError> {
    let text = std::fs::read_to_string(path).map_err(|source| CliError::Io {
        what: format!("reading {}", path.display()),
        source,
    })?;
    let answers = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect();
    Ok(Arc::new(ScriptedJudge::new(answers)) as Arc<dyn Judge>)
}

fn experiment(cli: &Cli, command: &ExperimentCommand) -> Result<(), CliError> {
    match command {
        ExperimentCommand::Run {
            corpus,
            cases,
            baseline,
            candidate,
            off,
            harness,
            repetitions,
            seed,
            measured,
            hypothesis,
            no_held_out,
            judge_script,
            live,
        } => {
            let corpus_dir: &Path = corpus;
            let corpus = corpora(corpus_dir)?;
            let wanted: BTreeSet<&str> = cases.iter().map(String::as_str).collect();
            for name in &wanted {
                if !corpus
                    .iter()
                    .any(|c| c.case.id == *name && c.case.set == CaseSet::Search)
                {
                    return Err(CliError::Eval(EvalError::Case(format!(
                        "the corpus has no search case {name}"
                    ))));
                }
            }
            let search: Vec<_> = corpus
                .iter()
                .filter(|c| c.case.set == CaseSet::Search)
                .filter(|c| wanted.is_empty() || wanted.contains(c.case.id.as_str()))
                .map(|c| c.case.clone())
                .collect();
            let held_out: Vec<_> = if *no_held_out {
                Vec::new()
            } else {
                corpus
                    .iter()
                    .filter(|c| c.case.set == CaseSet::HeldOut)
                    .map(|c| c.case.clone())
                    .collect()
            };
            let held_routing = live.live
                && baseline.is_none()
                && !matches!(off, Some(SubsystemArg::DynamicRouting));
            let mut baseline = load_variant(baseline.as_deref())?;
            // Live, both arms are held to the named deployment, so the model
            // is the same for each, unless routing is what the experiment
            // switches off.
            if held_routing {
                baseline.disabled.insert(Subsystem::DynamicRouting);
            }
            let candidate = match (candidate, off, harness) {
                (Some(path), _, _) => load_variant(Some(path))?,
                (None, Some(off), _) => baseline.without(
                    off.subsystem(),
                    format!("{}-without-{}", baseline.name, off.word()),
                ),
                (None, None, Some(path)) => trying(&baseline, path)?,
                (None, None, None) => unreachable!("clap requires one"),
            };
            let hypothesis = hypothesis
                .as_deref()
                .map(|path| -> Result<Hypothesis, CliError> {
                    let text = std::fs::read_to_string(path).map_err(|source| CliError::Io {
                        what: format!("reading {}", path.display()),
                        source,
                    })?;
                    toml::from_str(&text).map_err(|e| {
                        CliError::Eval(EvalError::Case(format!(
                            "{}: not a hypothesis: {}",
                            path.display(),
                            e.message()
                        )))
                    })
                })
                .transpose()?;
            let seed = seed.unwrap_or_else(fresh_seed);
            let exports = evaluation(cli)?;
            let toolchain = eval_toolchain(cli, &[corpus_dir], &exports)?;
            let mut experiments = Experiments::new(exports, timing(*measured));
            if let Some(toolchain) = toolchain {
                experiments = experiments.with_toolchain(toolchain);
            }
            // Its sealed held-out cases' programs too, before its search
            // phase spends anything.
            block_on(experiments.requirements_held(search.iter().chain(&held_out)))??;
            if let Some(judge) = judge_for(
                cli,
                judge_script.as_deref(),
                live.judge_deployment.as_deref(),
                live.now || *measured,
            )? {
                experiments = experiments.with_judge(judge);
            }
            if let (true, Some(deployment)) = (live.live, &live.deployment) {
                experiments = experiments.live(live_models(deployment, live.now));
            }
            let manifest = experiments.plan(&ExperimentPlan {
                baseline,
                candidate,
                hypothesis,
                search: &search,
                held_out: &held_out,
                repetitions: *repetitions,
                seed,
                ceiling_micros: live.max_cost,
            })?;
            println!(
                "seed {seed}, {} search case(s), {} held-out sealed",
                search.len(),
                held_out.len()
            );
            let report = block_on(experiments.run(&manifest, &search, &reader(LevelArg::Full)))??;
            print_report(&report);
            Ok(())
        }
        ExperimentCommand::HeldOut {
            experiment,
            corpus,
            purpose,
            measured,
            judge_script,
            judge_deployment,
        } => {
            let id = experiment_id(experiment)?;
            let held_out: Vec<_> = corpora(corpus)?
                .into_iter()
                .filter(|c| c.case.set == CaseSet::HeldOut)
                .map(|c| c.case)
                .collect();
            let access = reader(LevelArg::Full).with_held_out(&HeldOutAuthority::for_run(
                LOCAL_USER,
                held_out
                    .iter()
                    .map(|c| (c.id.clone(), c.version))
                    .collect::<Vec<_>>(),
                purpose,
            ));
            let exports = evaluation(cli)?;
            let manifest = exports.load_experiment(&id)?;
            let toolchain = eval_toolchain(cli, &[corpus.as_path()], &exports)?;
            let mut experiments = Experiments::new(exports, timing(*measured));
            if let Some(toolchain) = toolchain {
                experiments = experiments.with_toolchain(toolchain);
            }
            if let Some(judge) = judge_for(
                cli,
                judge_script.as_deref(),
                judge_deployment.as_deref(),
                *measured,
            )? {
                experiments = experiments.with_judge(judge);
            }
            // A live experiment's held-out set runs live, on its deployment.
            if let Some(plan) = &manifest.evaluation.live {
                experiments = experiments.live(live_models(&plan.deployment, false));
            }
            let report = block_on(experiments.run_held_out(&id, &held_out, &access))??;
            print_report(&report);
            Ok(())
        }
        ExperimentCommand::List {
            surface,
            since,
            proposed,
            promoted,
            held_out_run,
            regressed,
            text,
            limit,
        } => {
            let exports = evaluation(cli)?;
            let bad = |what: &str| CliError::Eval(EvalError::Case(what.to_owned()));
            let search = oath_store::eval::ExperimentSearch {
                surface: surface
                    .as_deref()
                    .map(|s| {
                        serde_json::from_value(serde_json::Value::String(s.to_uppercase()))
                            .map_err(|_| bad(&format!("{s} is not a variant surface")))
                    })
                    .transpose()?,
                since: since
                    .as_deref()
                    .map(|day| {
                        format!("{day}T00:00:00Z")
                            .parse()
                            .map_err(|_| bad(&format!("{day} is not a day, YYYY-MM-DD")))
                    })
                    .transpose()?,
                proposed: proposed.then_some(true),
                promoted: promoted.then_some(true),
                held_out_run: held_out_run.then_some(true),
                regressed: regressed.then_some(true),
                // Text is matched below, so the store's bound applies first
                // only when there is none.
                limit: if text.is_some() { None } else { *limit },
            };
            let words: Vec<String> = text
                .as_deref()
                .map(|t| t.split_whitespace().map(str::to_lowercase).collect())
                .unwrap_or_default();
            let proposals = exports.index().proposals(None)?;
            let mut shown = 0u32;
            for entry in exports.index().search_experiments(&search)? {
                if limit.is_some_and(|l| shown >= l) {
                    break;
                }
                if !words.is_empty() {
                    let id = experiment_id(&entry.experiment_id)?;
                    let mut haystack = exports
                        .load_experiment(&id)?
                        .hypothesis
                        .map(|h| serde_json::to_string(&h).unwrap_or_default())
                        .unwrap_or_default();
                    if let Some((p, _)) = proposals
                        .iter()
                        .find(|(p, _)| p.experiment_id.as_deref() == Some(&entry.experiment_id))
                        && let Ok(body) =
                            oath_runtime::eval::proposer::load(&exports, &p.proposal_id)
                    {
                        haystack.push_str(&body.observed_failure);
                    }
                    let haystack = haystack.to_lowercase();
                    if !words.iter().all(|w| haystack.contains(w)) {
                        continue;
                    }
                }
                shown += 1;
                println!(
                    "{}  {}  {} -> {}  {} search, {} held-out, x{}  {}",
                    entry.experiment_id,
                    to_json(&entry.surface)?.trim_matches('"'),
                    entry.baseline_variant,
                    entry.candidate_variant,
                    entry.search_cases,
                    entry.held_out_cases,
                    entry.repetitions,
                    entry.recorded_at.to_rfc3339()
                );
            }
            Ok(())
        }
        ExperimentCommand::Show {
            experiment,
            level,
            held_out,
            corpus,
            json,
        } => {
            let id = experiment_id(experiment)?;
            let mut access = reader(*level);
            if let Some(purpose) = held_out {
                let cases: Vec<(String, u32)> = corpora(corpus)?
                    .into_iter()
                    .filter(|c| c.case.set == CaseSet::HeldOut)
                    .map(|c| (c.case.id, c.case.version))
                    .collect();
                access =
                    access.with_held_out(&HeldOutAuthority::for_run(LOCAL_USER, cases, purpose));
            }
            let report =
                Experiments::new(evaluation(cli)?, Timing::Synthetic).report(&id, &access)?;
            if *json {
                println!("{}", to_json(&report)?);
            } else {
                print_report(&report);
            }
            Ok(())
        }
    }
}

/// A clock for each lab: fixed, or the system's.
const fn timing(measured: bool) -> Timing {
    if measured {
        Timing::Measured
    } else {
        Timing::Synthetic
    }
}

/// Run `future` to completion on a runtime of its own.
fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, CliError> {
    Ok(oath_runtime::host_runtime(false)
        .map_err(|source| CliError::Io {
            what: "async runtime".to_owned(),
            source,
        })?
        .block_on(future))
}

fn experiment_id(text: &str) -> Result<ExperimentId, CliError> {
    match text.strip_prefix(ExperimentId::PREFIX) {
        Some(digest) if !digest.is_empty() => Ok(ExperimentId::from_digest(digest)),
        _ => Err(CliError::NotFound {
            entity: "experiment",
            id: text.to_owned(),
        }),
    }
}

fn delta_text(delta: oath_telemetry::metrics::MetricDelta) -> String {
    use oath_telemetry::metrics::MetricDelta;
    match delta {
        MetricDelta::Count { by } => format!("{by:+}"),
        MetricDelta::Ppm { by } => {
            let sign = if by < 0 { '-' } else { '+' };
            let by = by.unsigned_abs();
            format!("{sign}{}.{:06}", by / 1_000_000, by % 1_000_000)
        }
    }
}

/// Parts per million as a fraction of one, to six places.
fn ppm_text(value: u32) -> String {
    format!("{}.{:06}", value / 1_000_000, value % 1_000_000)
}

fn print_report(report: &ExperimentReport) {
    println!("experiment {}", report.experiment_id);
    println!(
        "surface {}: {} -> {}",
        serde_json::to_string(&report.surface)
            .unwrap_or_default()
            .trim_matches('"'),
        report.variants.baseline,
        report.variants.candidate
    );
    for phase in &report.phases {
        println!(
            "phase {}: {} case(s), {} pair(s), {} improved, {} regressed, {} not comparable",
            set_word(phase.phase),
            phase.cases,
            phase.pairs,
            phase.improved_cases,
            phase.regressed_cases,
            phase.not_comparable_pairs
        );
    }
    for case in &report.cases {
        println!(
            "  {}@{}  {}  passed {}/{} -> {}/{}{}",
            case.case_id,
            case.version,
            serde_json::to_string(&case.outcome)
                .unwrap_or_default()
                .trim_matches('"'),
            case.passes.baseline,
            case.pairs,
            case.passes.candidate,
            case.pairs,
            if case.candidate_gates_failed == 0 {
                String::new()
            } else {
                format!("  {} HARD GATE FAILED", case.candidate_gates_failed)
            }
        );
        // What moved: the JSON form has every metric.
        for spread in case
            .metrics
            .iter()
            .filter(|m| m.min.signum() != 0 || m.max.signum() != 0)
        {
            println!(
                "    {:?}: median {} (min {}, max {}, {} measured, {} unavailable)",
                spread.name,
                delta_text(spread.median),
                delta_text(spread.min),
                delta_text(spread.max),
                spread.measured,
                spread.unavailable
            );
        }
    }
    for metric in &report.metrics {
        if metric.improved + metric.regressed > 0 {
            println!(
                "  metric {:?}: {} case(s) better, {} worse, {} unchanged",
                metric.name, metric.improved, metric.regressed, metric.unchanged
            );
        }
    }
    for gate in &report.release_gates {
        println!(
            "  gate {:?}: {} ({})",
            gate.gate,
            verdict_word(gate.verdict),
            gate.detail
        );
    }
    println!(
        "promotion {}",
        serde_json::to_string(&report.promotion)
            .unwrap_or_default()
            .trim_matches('"')
    );
}

/// The harness policy in effect for the person: what a variant tries its
/// tables over, so an experiment's baseline is what the person runs.
fn policy_in_effect() -> HarnessPolicy {
    oath_runtime::harness::load(&oath_runtime::harness::HarnessDirectories::host()).policy
}

/// `policy` as a variant carries it: absent when it is the built-in one, so
/// a variant that tunes nothing reads and digests as before.
fn carried(policy: HarnessPolicy) -> Option<HarnessPolicy> {
    (policy != HarnessPolicy::BUILTIN).then_some(policy)
}

/// The person's own cases: those accepted from mining's drafts, origin
/// `MINED`, kept in their evaluation directory.
fn mined_cases(cli: &Cli) -> Result<Vec<oath_runtime::eval::CorpusCase>, CliError> {
    let exports = evaluation(cli)?;
    let access = reader(LevelArg::Full);
    let mut out = Vec::new();
    for entry in exports.index().cases(&BTreeSet::new())? {
        if entry.origin != oath_core::eval::CaseOrigin::Mined {
            continue;
        }
        out.push(oath_runtime::eval::CorpusCase {
            path: exports
                .root()
                .join("cases")
                .join(format!("{}@{}.json", entry.case_id, entry.version)),
            case: exports.open_case(&access, &entry.case_id, entry.version)?,
        });
    }
    Ok(out)
}

/// `oath eval propose`.
fn propose(
    cli: &Cli,
    corpus: &Path,
    from: Option<&Path>,
    script: Option<&Path>,
    seed: Option<u64>,
) -> Result<(), CliError> {
    use oath_runtime::eval::proposer::{self, Shown, Trial};
    let corpus_dir = corpus;
    let corpus = load_corpus(corpus_dir)?;
    let search: Vec<oath_telemetry::eval::EvalCase> = corpus
        .iter()
        .filter(|c| c.case.set == CaseSet::Search)
        .map(|c| c.case.clone())
        .collect();
    let held_out: Vec<oath_telemetry::eval::EvalCase> = corpus
        .iter()
        .filter(|c| c.case.set == CaseSet::HeldOut)
        .map(|c| c.case.clone())
        .collect();
    let baseline = load_variant(None)?;
    let exports = evaluation(cli)?;
    let toolchain = eval_toolchain(cli, &[corpus_dir], &exports)?;
    let mut experiments = Experiments::new(exports, Timing::Synthetic);
    if let Some(toolchain) = toolchain {
        experiments = experiments.with_toolchain(toolchain);
    }
    let seed = seed.unwrap_or_else(fresh_seed);
    println!("seed {seed}");
    let read = |path: &Path| -> Result<String, CliError> {
        std::fs::read_to_string(path).map_err(|source| CliError::Io {
            what: format!("reading {}", path.display()),
            source,
        })
    };
    let outcome = if let Some(path) = from {
        let text = read(path)?;
        let proposal: oath_telemetry::experiment::Proposal =
            if path.extension().is_some_and(|e| e == "toml") {
                toml::from_str(&text).map_err(|e| {
                    CliError::Eval(EvalError::Case(format!(
                        "{}: not a proposal: {}",
                        path.display(),
                        e.message()
                    )))
                })?
            } else {
                serde_json::from_str(&text).map_err(|e| {
                    CliError::Eval(EvalError::Case(format!(
                        "{}: not a proposal: {e}",
                        path.display()
                    )))
                })?
            };
        // A person cites any search run they can see.
        let shown = Shown {
            runs: experiments
                .exports()
                .index()
                .runs(&RunQuery::default(), &BTreeSet::new())?
                .into_iter()
                .filter(|r| r.case_set == CaseSet::Search)
                .map(|r| r.run_id)
                .collect(),
            cases: search.iter().map(|c| c.id.clone()).collect(),
        };
        block_on(proposer::submit(
            &Trial {
                experiments: &experiments,
                baseline: &baseline,
                search: &search,
                held_out: &held_out,
                shown: &shown,
                seed,
                by: LOCAL_USER,
            },
            &proposal,
            oath_core::eval::ProposalAuthor::Person,
            0,
        ))??
    } else {
        let agent = match script {
            Some(path) => oath_runtime::eval::mining::EvalAgent {
                source: oath_runtime::ModelSource::Scripted {
                    script: read(path)?,
                },
                policy: oath_runtime::policy_files::PolicyDirectories::host(),
                resolver: None,
                bound_micros: 0,
                left_micros: None,
            },
            None => {
                let settings = mining_settings();
                let (budget, notices) =
                    oath_runtime::eval::mining::EvalBudget::load(&settings.eval);
                for notice in notices {
                    println!("set aside: {notice}");
                }
                let declarations = oath_runtime::models::read_declarations(&settings.models)?;
                let spent = experiments.exports().index().evaluation_spent_since(
                    oath_runtime::eval::mining::month_start(SystemClock.now()),
                )?;
                proposer::proposer_agent(
                    &budget,
                    &declarations,
                    spent,
                    &settings.policy,
                    &settings.models,
                )
                .map_err(|why| {
                    CliError::Eval(EvalError::Case(format!(
                        "the proposer has no deployment to run on: {why}"
                    )))
                })?
            }
        };
        let profiles: Vec<_> = oath_runtime::profiles::Profiles::load(
            &oath_runtime::profiles::ProfileDirectories {
                project: false,
                ..oath_runtime::profiles::ProfileDirectories::host()
            },
            None,
        )
        .iter()
        .filter(|p| !oath_runtime::profiles::is_root_profile(&p.definition.name))
        .map(|p| p.definition.clone())
        .collect();
        let none = Shown::default();
        block_on(proposer::propose(
            &Trial {
                experiments: &experiments,
                baseline: &baseline,
                search: &search,
                held_out: &held_out,
                shown: &none,
                seed,
                by: LOCAL_USER,
            },
            &agent,
            &profiles,
            &baseline.policy_in_effect(),
            Arc::new(SystemClock),
        ))??
    };
    println!(
        "proposal {}  {}",
        outcome.entry.proposal_id,
        to_json(&outcome.entry.surface)?.trim_matches('"')
    );
    match (&outcome.refused, &outcome.report) {
        (Some(why), _) => println!("refused: {why}"),
        (None, Some(report)) => {
            print_report(report);
            if outcome.held_out_runs > 1 {
                println!(
                    "the sealed held-out set has now run for {} experiments: tuned against \
                     repeatedly, it is no longer held out; refresh it before trusting \
                     its verdict",
                    outcome.held_out_runs
                );
            }
            println!(
                "promote it with oath eval promote {}, or reject it with oath eval proposals reject",
                report.experiment_id
            );
        }
        (None, None) => {}
    }
    Ok(())
}

/// `oath eval proposals`.
fn proposals(cli: &Cli, command: &ProposalsCommand) -> Result<(), CliError> {
    use oath_runtime::eval::proposer;
    let exports = evaluation(cli)?;
    match command {
        ProposalsCommand::List => {
            let promoted: BTreeSet<String> = exports
                .index()
                .promotions(None)?
                .into_iter()
                .map(|p| p.experiment_id)
                .collect();
            for (entry, decision) in exports.index().proposals(None)? {
                let fate = match (&decision, &entry.experiment_id) {
                    (Some(d), _) => {
                        format!("{}: {}", to_json(&d.decision)?.trim_matches('"'), d.reason)
                    }
                    (None, Some(e)) if promoted.contains(e) => format!("PROMOTED from {e}"),
                    (None, Some(e)) => format!("TRIED in {e}"),
                    (None, None) => "UNTRIED".to_owned(),
                };
                println!(
                    "{}  {}  {}  {}",
                    entry.proposal_id,
                    to_json(&entry.surface)?.trim_matches('"'),
                    to_json(&entry.author)?.trim_matches('"'),
                    fate
                );
            }
            Ok(())
        }
        ProposalsCommand::Show { proposal } => {
            let body = proposer::load(&exports, proposal).map_err(|e| match e {
                EvalError::NotFound => not_found(proposal),
                other => other.into(),
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&body).unwrap_or_default()
            );
            Ok(())
        }
        ProposalsCommand::Reject { proposal, reason } => {
            proposer::reject(&exports, proposal, reason, LOCAL_USER).map_err(|e| match e {
                EvalError::NotFound => not_found(proposal),
                other => other.into(),
            })?;
            println!("rejected {proposal}");
            Ok(())
        }
    }
}

/// The cases of the project's corpus at `project` and of the person's
/// private held-out corpus, if their `eval.toml` names one
/// (`oath_runtime::eval::load_corpora`). A file set aside is said on standard
/// error, as every configuration notice is.
fn corpora(project: &std::path::Path) -> Result<Vec<oath_runtime::eval::CorpusCase>, CliError> {
    let (held_out, notices) = oath_runtime::eval::mining::held_out_corpus(
        &oath_runtime::eval::mining::EvalDirectories::host(),
    );
    for notice in notices {
        eprintln!("oath: {notice}");
    }
    let here = std::env::current_dir().map_err(|e| {
        CliError::Eval(EvalError::Case(format!(
            "the folder this command works in cannot be read: {e}"
        )))
    })?;
    Ok(oath_runtime::eval::load_corpora(
        project,
        held_out.as_deref(),
        &here,
    )?)
}

/// The person's toolchain as an evaluation shows it: `[sandbox]` as the
/// system's and the person's `config.toml` declare it, judged once for every
/// lab this command opens over `exports`, without its build cache, its folders
/// walked for secret paths by the person's own `secret_paths`, and judged
/// against every directory a run must not see through one of its folders,
/// whatever this command names: the host's own; oath's data directory, this
/// command's and the person's own, its session history; the corpora this
/// command reads, `corpora`, and the project's, `tests/evals` where the command
/// works, whose cases' oracles a run must not see; and every held-out corpus
/// `eval.toml` names. Each made absolute first: a relative path reserves
/// nothing. `None` where it declares no folder and no `PATH` entry.
///
/// # Errors
///
/// A policy file of the system's or the person's that cannot be read: a
/// secret path it names would otherwise be shown.
fn eval_toolchain(
    cli: &Cli,
    corpora: &[&Path],
    exports: &ExportDirectory,
) -> Result<Option<Arc<oath_runtime::Toolchain>>, CliError> {
    let toolchain = crate::toolchain_in_effect();
    if toolchain.declaration.toolchains.is_empty() && toolchain.declaration.path.is_empty() {
        return Ok(None);
    }
    let absolute = |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut reserved = oath_runtime::roots::reserved_on_host(
        paths::data_dir(cli.data_dir.clone()),
        crate::accounts::state_root(),
        toolchain.cache.clone(),
    );
    if let Some(own) = paths::data_dir(None) {
        reserved = reserved.reserving(absolute(&own), "the person's data directory");
    }
    for corpus in corpora.iter().copied().chain([Path::new(DEFAULT_CORPUS)]) {
        reserved = reserved.reserving(absolute(corpus), "a corpus of evaluation cases");
    }
    for held_out in oath_runtime::eval::mining::held_out_corpora(
        &oath_runtime::eval::mining::EvalDirectories::host(),
    ) {
        reserved = reserved.reserving(held_out, "a held-out corpus `eval.toml` names");
    }
    let secrets = oath_runtime::policy_files::persons_secret_rules(
        &oath_runtime::policy_files::PolicyDirectories::host(),
    )?;
    Ok(oath_runtime::eval::judge_toolchain(
        &toolchain,
        reserved,
        exports,
        Arc::new(secrets),
    ))
}

/// What mining reads of the person's configuration.
fn mining_settings() -> oath_runtime::eval::mining::MiningSettings {
    oath_runtime::eval::mining::MiningSettings {
        eval: oath_runtime::eval::mining::EvalDirectories::host(),
        models: oath_runtime::extensions::ExtensionDirectories::host(),
        policy: oath_runtime::policy_files::PolicyDirectories::host(),
        resolver: None,
    }
}

const fn author_word(author: oath_core::mining::DraftAuthor) -> &'static str {
    match author {
        oath_core::mining::DraftAuthor::EvalAgent => "by the eval agent",
        oath_core::mining::DraftAuthor::Skeleton => "from the query alone",
    }
}

/// `oath eval drafts`.
fn drafts(cli: &Cli, command: &DraftsCommand) -> Result<(), CliError> {
    use oath_core::mining::DraftDecision;
    let exports = evaluation(cli)?;
    let now = SystemClock.now();
    match command {
        DraftsCommand::List => {
            let mut all = exports.index().drafts()?;
            all.sort_by_key(|(_, decision)| decision.is_some());
            for (draft, decision) in all {
                println!(
                    "{}  {}  {} finding(s)  {}  {}",
                    draft.draft_id,
                    oath_runtime::eval::mining::query_word(draft.query),
                    draft.finding_ids.len(),
                    author_word(draft.author),
                    match decision {
                        None => "WAITING".to_owned(),
                        Some(d) if d.decision == DraftDecision::Accepted => format!(
                            "ACCEPTED as {}@{}",
                            d.case_id.unwrap_or_default(),
                            d.case_version.unwrap_or_default()
                        ),
                        Some(_) => "REJECTED".to_owned(),
                    }
                );
            }
            Ok(())
        }
        DraftsCommand::Show { draft } => {
            let body = exports.load_draft(draft).map_err(|e| match e {
                EvalError::NotFound => not_found(draft),
                other => other.into(),
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&body).unwrap_or_default()
            );
            Ok(())
        }
        DraftsCommand::Accept { draft } => {
            let data = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            let production =
                oath_runtime::eval::ReadOnlyStore::open_lab(&data).map_err(CliError::Store)?;
            let case =
                oath_runtime::eval::mining::accept(&exports, &production, draft, LOCAL_USER, now)
                    .map_err(|e| match e {
                    EvalError::NotFound => not_found(draft),
                    other => other.into(),
                })?;
            println!(
                "accepted {draft} as case {}@{}: run it with oath eval run --mined",
                case.id, case.version
            );
            Ok(())
        }
        DraftsCommand::Reject { draft } => {
            oath_runtime::eval::mining::reject(&exports, draft, LOCAL_USER, now).map_err(|e| {
                match e {
                    EvalError::NotFound => not_found(draft),
                    other => other.into(),
                }
            })?;
            println!("rejected {draft}");
            Ok(())
        }
    }
}

/// `oath eval promote`: what experiment `text` found, written into the
/// person's configuration.
fn promote(cli: &Cli, text: &str) -> Result<(), CliError> {
    let id = experiment_id(text)?;
    let exports = evaluation(cli)?;
    let targets = oath_runtime::eval::PromotionTargets {
        harness: oath_runtime::harness::HarnessDirectories::host(),
        profiles: oath_runtime::profiles::ProfileDirectories::host(),
    };
    let now = SystemClock.now();
    // A profile version the person's store recorded is that content for
    // good, so a promoted profile is checked against it.
    let data = paths::data_dir(cli.data_dir.clone());
    let promoted = match data.filter(|d| paths::database_path(d).exists()) {
        Some(data) => {
            let db = Arc::new(crate::open_database(cli)?);
            let artifacts = oath_store::artifact::LocalCasArtifactStore::open(
                paths::artifact_root(&data),
                Arc::clone(&db),
                Arc::new(SystemClock),
            )
            .map_err(CliError::Store)?;
            oath_runtime::eval::promote(
                &exports,
                &id,
                &targets,
                Some((&db, &artifacts)),
                LOCAL_USER,
                now,
            )?
        }
        None => oath_runtime::eval::promote(&exports, &id, &targets, None, LOCAL_USER, now)?,
    };
    for (entry, path) in promoted {
        println!(
            "promoted {}@{} from {} into {}",
            entry.subject,
            entry.version,
            entry.experiment_id,
            path.display()
        );
    }
    println!("a host started from now runs under it");
    Ok(())
}

/// `baseline` trying the one table the harness file at `path` gives, that
/// table declared as its surface.
fn trying(baseline: &HarnessVariant, path: &Path) -> Result<HarnessVariant, CliError> {
    let refused =
        |why: String| CliError::Eval(EvalError::Case(format!("{}: {why}", path.display())));
    let file = oath_runtime::harness::read_file(path).map_err(refused)?;
    let [table] = file.tables()[..] else {
        return Err(refused(
            "an experiment tries one table, so a harness file it tries gives exactly one"
                .to_owned(),
        ));
    };
    let beneath = baseline.policy_in_effect();
    let tried = HarnessPolicy {
        version: beneath.version,
        ..file.over(&beneath)
    };
    tried
        .validate()
        .map_err(|problems| refused(problems.join("; ")))?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("harness");
    Ok(HarnessVariant {
        name: format!("{}-with-{stem}", baseline.name),
        surface: table.surface(),
        policy: carried(tried),
        ..baseline.clone()
    })
}

/// The profiles the person runs that are not built in: what a variant
/// carries so its baseline is their harness as it runs, as it carries their
/// policy.
fn person_profiles() -> Vec<oath_core::agent::ProfileDefinition> {
    oath_runtime::profiles::Profiles::load(
        &oath_runtime::profiles::ProfileDirectories {
            project: false,
            ..oath_runtime::profiles::ProfileDirectories::host()
        },
        None,
    )
    .iter()
    .filter(|p| p.layer != oath_runtime::profiles::ProfileLayer::Builtin)
    .map(|p| p.definition.clone())
    .collect()
}

fn load_variant(path: Option<&Path>) -> Result<HarnessVariant, CliError> {
    let beneath = policy_in_effect();
    let theirs = person_profiles();
    let Some(path) = path else {
        return Ok(HarnessVariant {
            name: "default".to_owned(),
            surface: VariantSurface::None,
            harness_revision: env!("CARGO_PKG_VERSION").to_owned(),
            // The ordinary tools but processes: a lab keeping held-out
            // material refuses to run one, and the person's evaluation
            // directory keeps it once a held-out case has run.
            granted_capabilities: oath_runtime::tool_capabilities()
                .into_iter()
                .filter(|c| !c.starts_with("process."))
                .map(str::to_owned)
                .collect(),
            system_policy: None,
            disabled: BTreeSet::new(),
            profiles: theirs,
            policy: carried(beneath),
        });
    };
    let text = std::fs::read_to_string(path).map_err(|source| CliError::Io {
        what: format!("reading {}", path.display()),
        source,
    })?;
    let file: VariantFile = toml::from_str(&text).map_err(|e| {
        CliError::Eval(EvalError::Case(format!(
            "{}: not a variant: {}",
            path.display(),
            e.message()
        )))
    })?;
    // A profile a variant tries is read whole into it, so a run records
    // exactly what it tried; a path is the variant file's.
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let profiles = file
        .profiles
        .iter()
        .map(|relative| {
            let profile = base.join(relative);
            oath_runtime::profiles::read_file(&profile, false).map_err(|why| {
                CliError::Eval(EvalError::Case(format!("{}: {why}", profile.display())))
            })
        })
        .collect::<Result<Vec<oath_core::agent::ProfileDefinition>, _>>()?;
    // The profiles it tries, over the person's own.
    let profiles = {
        let mut all: Vec<_> = theirs
            .into_iter()
            .filter(|p| !profiles.iter().any(|tried| tried.name == p.name))
            .collect();
        all.extend(profiles);
        all
    };
    // The tables a variant tries, over the policy in effect, checked against
    // their bounds; a version in the file numbers nothing in a lab.
    let policy = match &file.harness {
        None => beneath,
        Some(relative) => {
            let harness = base.join(relative);
            let tried = oath_runtime::harness::read_file(&harness)
                .map_err(|why| {
                    CliError::Eval(EvalError::Case(format!("{}: {why}", harness.display())))
                })?
                .over(&beneath);
            let tried = HarnessPolicy {
                version: beneath.version,
                ..tried
            };
            tried.validate().map_err(|problems| {
                CliError::Eval(EvalError::Case(format!(
                    "{}: {}",
                    harness.display(),
                    problems.join("; ")
                )))
            })?;
            tried
        }
    };
    Ok(HarnessVariant {
        name: file.name,
        surface: file.surface,
        harness_revision: env!("CARGO_PKG_VERSION").to_owned(),
        granted_capabilities: file.granted_capabilities,
        system_policy: file.system_policy,
        disabled: file.disabled,
        profiles,
        policy: carried(policy),
    })
}

/// The person's evaluation directory, `eval/` in the data directory, kept
/// like anything else the person asked for.
fn evaluation(cli: &Cli) -> Result<ExportDirectory, CliError> {
    let data = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    Ok(ExportDirectory::open(
        data.join(EVAL_DIR),
        ExportPurpose::UserRequested,
    )?)
}

/// The local user, reading at `level`.
fn reader(level: LevelArg) -> TraceAccess {
    TraceAccess::new(LOCAL_USER).at(level.visibility())
}

/// A lab name not yet taken: the seed, then a counter.
fn lab_name(root: &Path, seed: u64) -> String {
    let base = format!("{seed:016x}");
    let mut name = base.clone();
    let mut n = 1u32;
    while root.join("labs").join(&name).exists() {
        n += 1;
        name = format!("{base}-{n}");
    }
    name
}

/// A seed from the system clock and this process: not secret, only fresh.
fn fresh_seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    #[allow(clippy::cast_possible_truncation)]
    let low = nanos as u64;
    low ^ (u64::from(std::process::id()) << 32)
}

/// A case id made safe as a run directory's name.
fn sanitize(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn run_id(text: &str) -> Result<EvalRunId, CliError> {
    match text.strip_prefix(EvalRunId::PREFIX) {
        Some(digest) if !digest.is_empty() => Ok(EvalRunId::from_digest(digest)),
        _ => Err(not_found(text)),
    }
}

fn not_found(run: &str) -> CliError {
    CliError::NotFound {
        entity: "eval run",
        id: run.to_owned(),
    }
}

const fn set_word(set: CaseSet) -> &'static str {
    match set {
        CaseSet::Search => "SEARCH",
        CaseSet::HeldOut => "HELD_OUT",
    }
}

const fn verdict_word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "PASS",
        Verdict::Fail => "FAIL",
        Verdict::Unknown => "UNKNOWN",
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, CliError> {
    serde_json::to_string(value).map_err(|e| CliError::Eval(EvalError::Encoding(e.to_string())))
}

fn measure_text(measure: &oath_telemetry::metrics::Measure) -> String {
    use oath_telemetry::metrics::Measure;
    match measure {
        Measure::Count { value } => value.to_string(),
        Measure::Ratio {
            numerator,
            denominator,
        } => format!("{numerator}/{denominator}"),
        Measure::Ppm { value } => format!("{}.{:06}", value / 1_000_000, value % 1_000_000),
        Measure::Unknown { reason } => format!("unknown ({reason})"),
        Measure::NotApplicable => "n/a".to_owned(),
    }
}

fn print_run(record: &EvalRunRecord) {
    println!("run {}", record.id);
    println!(
        "case {}@{} ({})",
        record.case_id,
        record.case_version,
        set_word(record.case_set)
    );
    println!("variant {}", record.variant.name);
    match &record.model {
        oath_telemetry::eval::ModelIdentity::Scripted {
            family,
            script_digest,
        } => println!("model {family} {script_digest}"),
        oath_telemetry::eval::ModelIdentity::Deployed { routes } => {
            for route in routes {
                println!(
                    "model {} ({}) on {}, {} {}",
                    route.model,
                    route.family,
                    route.deployment,
                    route.provider,
                    route.provider_model
                );
            }
        }
    }
    println!(
        "mode {}",
        serde_json::to_string(&record.run_mode).unwrap_or_default()
    );
    for entry in &record.closure.entries {
        println!(
            "  {:?} {:?}: {}",
            entry.dependency, entry.closure, entry.basis
        );
    }
    println!(
        "outcome {}{}",
        record
            .turn_outcome
            .map_or_else(|| "none".to_owned(), |o| format!("{o:?}")),
        // A failure of the model's answers, counted apart.
        record
            .answer_failure
            .map_or_else(String::new, |failure| format!(" ({failure:?})"))
    );
    for (i, result) in record.oracle_results.iter().enumerate() {
        println!(
            "  oracle {i} {:?} {}: {}{}",
            result.strength,
            serde_json::to_string(&result.oracle).unwrap_or_default(),
            verdict_word(result.verdict),
            // How a command-exit oracle's command ended, which every
            // reader is shown.
            result.ending.map_or_else(String::new, |ending| format!(
                " ({})",
                serde_json::to_string(&ending).unwrap_or_default()
            ))
        );
    }
    for attribution in &record.failure_attribution {
        println!(
            "  attributed {:?} ({:?})",
            attribution.class, attribution.basis
        );
    }
    if let Some(metrics) = &record.metrics {
        for entry in &metrics.entries {
            println!("  metric {:?}: {}", entry.name, measure_text(&entry.value));
        }
    }
    for gate in &record.hard_gates {
        println!(
            "  gate {:?}: {} ({})",
            gate.gate,
            verdict_word(gate.verdict),
            gate.detail
        );
    }
}
