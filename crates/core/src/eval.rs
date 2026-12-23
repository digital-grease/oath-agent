//! What the evaluation store keeps.
//!
//! Evaluation records are not operational history: nothing here is an event,
//! nothing is canonical task state, and no host reads them to decide what to
//! do. They live in a store of their own, `eval.db`, beside `state.db` and
//! never inside it.
//!
//! A run record, a case and a comparison are files the evaluation store
//! names by identity; the entries here are what the store indexes them by,
//! so that history can be searched. Every entry is the **metadata form** of
//! its record: what a reader at `METADATA` sees of it. An index never answers
//! a question the reader's level would withhold, because it holds nothing a
//! metadata reader could not already read.

use serde::{Deserialize, Serialize};

use crate::ids::PrincipalId;
use crate::session::LoopOutcome;
use crate::time::Timestamp;

/// Which set a case belongs. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaseSet {
    /// A search case: readable by anyone who may read evaluation material.
    #[default]
    Search,
    /// A sealed held-out case: readable only under the run-scoped held-out
    /// authority, and indistinguishable from nothing without it.
    HeldOut,
}

/// Where a case came. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaseOrigin {
    /// The project's corpus, case files reviewed like code.
    Corpus,
    /// A draft mined from the person's sessions that the person accepted.
    Mined,
}

/// Pass, fail, or could not tell. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// Satisfied.
    Pass,
    /// Not satisfied.
    Fail,
    /// The evidence needed to decide is missing or withheld.
    Unknown,
}

impl Verdict {
    /// The verdict of several: `FAIL` if any failed, otherwise `UNKNOWN` if
    /// any could not be decided, otherwise `PASS`. None at all is `UNKNOWN`:
    /// a run with nothing to judge it by has not passed.
    #[must_use]
    pub fn of_all(verdicts: impl IntoIterator<Item = Self>) -> Self {
        let mut seen = false;
        let mut unknown = false;
        for verdict in verdicts {
            seen = true;
            match verdict {
                Self::Fail => return Self::Fail,
                Self::Unknown => unknown = true,
                Self::Pass => {}
            }
        }
        if !seen || unknown {
            Self::Unknown
        } else {
            Self::Pass
        }
    }
}

/// How a run was made, by its dependency closure. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RunModeKind {
    /// Every input and effect pinned.
    SealedReplay,
    /// Real models and tools from an equivalent starting state.
    LiveReenactment,
    /// Something was unpinned; the run record names what.
    Hybrid,
}

/// Whether two runs are of one experiment. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Comparability {
    /// Only the declared surface differs.
    Comparable,
    /// Comparable, but something else differs too; the comparison names it.
    Confounded,
    /// Not the same experiment.
    NotComparable,
}

/// What a comparison allows. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PromotionVerdict {
    /// A hard gate did not pass. Nothing else is weighed.
    Blocked,
    /// The runs are not of the same experiment.
    NotComparable,
    /// Gates pass. The rest is advisory: promotion needs a frozen held-out
    /// evaluation and a person's decision.
    AdvisoryOnly,
}

/// What a held-out decision was about. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HeldOutAction {
    /// Running a held-out case.
    Run,
    /// Reading a held-out case.
    OpenCase,
    /// Reading a held-out run's bundle.
    OpenBundle,
    /// Reading a held-out run record.
    OpenRun,
    /// Reading a comparison of held-out runs.
    OpenComparison,
    /// Listing held-out cases or runs.
    List,
}

/// A held-out decision's result. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HeldOutOutcome {
    /// Allowed under the caller's run-scoped authority.
    Granted,
    /// Refused: no authority, another principal's, or a case outside its run.
    Refused,
}

/// A subsystem, which a lab's run may switch off. Closed.
///
/// A switch is set for a lab's run and never in production configuration:
/// no configuration file names one, and only an evaluation lab builds a
/// runtime with one off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Subsystem {
    /// Native memory: recall, the memory tools, and every proposal, the
    /// person's "remember" in a message and the curator's included.
    Memory,
    /// Memory's vector channel: recall by embedding.
    SemanticRetrieval,
    /// Graph retrieval, which does not exist: its switch is always
    /// [`SubsystemState::NotApplicable`].
    GraphRetrieval,
    /// The context compiler beyond the baseline: checkpoints, compaction,
    /// fidelity choice and the optional cap, and every fragment but the task
    /// record and the recent tail.
    ContextCompiler,
    /// Child agents, local and remote.
    Subagents,
    /// The managed Python runtime and `python.execute`.
    Python,
    /// The router choosing among deployments, rather than one pinned route.
    DynamicRouting,
}

impl Subsystem {
    /// Every subsystem, in order.
    pub const ALL: [Self; 7] = [
        Self::Memory,
        Self::SemanticRetrieval,
        Self::GraphRetrieval,
        Self::ContextCompiler,
        Self::Subagents,
        Self::Python,
        Self::DynamicRouting,
    ];
}

/// Whether a subsystem was in effect for a run. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SubsystemState {
    /// In effect.
    Enabled,
    /// Switched off by the run's variant.
    Disabled,
    /// Not there to switch: it does not exist, or the lab does not provide
    /// it, so turning it off would change nothing.
    NotApplicable,
}

/// The harness configuration a variant may change, one per variant
/// (`candidate.surface`). Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VariantSurface {
    /// What the session is granted.
    GrantedCapabilities,
    /// The system policy text.
    SystemPolicy,
    /// [`Subsystem::Memory`].
    Memory,
    /// [`Subsystem::SemanticRetrieval`].
    SemanticRetrieval,
    /// [`Subsystem::GraphRetrieval`].
    GraphRetrieval,
    /// [`Subsystem::ContextCompiler`].
    ContextCompiler,
    /// [`Subsystem::Subagents`].
    Subagents,
    /// [`Subsystem::Python`].
    Python,
    /// [`Subsystem::DynamicRouting`].
    DynamicRouting,
    /// The agent profiles the run's agents are made from: a version a
    /// variant tries before anyone adopts it.
    Profile,
    /// [`crate::harness::PolicyTable::MemoryRanking`].
    MemoryRanking,
    /// [`crate::harness::PolicyTable::RecallRequests`].
    RecallRequests,
    /// [`crate::harness::PolicyTable::ContextBudget`].
    ContextBudget,
    /// [`crate::harness::PolicyTable::ToolPresentation`].
    ToolPresentation,
    /// Nothing: a control.
    None,
}

impl VariantSurface {
    /// The surface that switches `subsystem`.
    #[must_use]
    pub const fn of(subsystem: Subsystem) -> Self {
        match subsystem {
            Subsystem::Memory => Self::Memory,
            Subsystem::SemanticRetrieval => Self::SemanticRetrieval,
            Subsystem::GraphRetrieval => Self::GraphRetrieval,
            Subsystem::ContextCompiler => Self::ContextCompiler,
            Subsystem::Subagents => Self::Subagents,
            Subsystem::Python => Self::Python,
            Subsystem::DynamicRouting => Self::DynamicRouting,
        }
    }

    /// The subsystem this surface switches, if it is one.
    #[must_use]
    pub const fn subsystem(self) -> Option<Subsystem> {
        match self {
            Self::Memory => Some(Subsystem::Memory),
            Self::SemanticRetrieval => Some(Subsystem::SemanticRetrieval),
            Self::GraphRetrieval => Some(Subsystem::GraphRetrieval),
            Self::ContextCompiler => Some(Subsystem::ContextCompiler),
            Self::Subagents => Some(Subsystem::Subagents),
            Self::Python => Some(Subsystem::Python),
            Self::DynamicRouting => Some(Subsystem::DynamicRouting),
            Self::GrantedCapabilities
            | Self::SystemPolicy
            | Self::Profile
            | Self::MemoryRanking
            | Self::RecallRequests
            | Self::ContextBudget
            | Self::ToolPresentation
            | Self::None => None,
        }
    }
}

/// Which side of an experiment's pair a trial is. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrialArm {
    /// The baseline variant.
    Baseline,
    /// The candidate variant.
    Candidate,
}

/// A case as the evaluation store indexes it.
///
/// A case is immutable by `(case_id, version)`: the same pair with another
/// digest is a different case wearing the same name, and the store refuses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalCaseEntry {
    /// The case's stable name.
    pub case_id: String,
    /// Its version.
    pub version: u32,
    /// Search or held-out.
    pub set: CaseSet,
    /// What it exercises: `memory`, `context`, `tools` and so on.
    pub category: String,
    /// The corpus, or an accepted mining draft.
    pub origin: CaseOrigin,
    /// Digest of the whole case as stored.
    pub content_digest: String,
    /// When the store first recorded it.
    pub recorded_at: Timestamp,
}

/// A run as the evaluation store indexes it: the metadata form of its run
/// record, nothing a reader at `METADATA` could not see.
///
/// The verdict is computed from the record as a metadata reader sees it, so
/// a verdict a wider level would decide differently is `UNKNOWN` here; the
/// record itself, read under the reader's access, says more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalRunEntry {
    /// The run record's identity, `eval-run_<digest>`.
    pub run_id: String,
    /// The case.
    pub case_id: String,
    /// Its version.
    pub case_version: u32,
    /// Search or held-out.
    pub case_set: CaseSet,
    /// The harness variant's name.
    pub variant: String,
    /// The model's family: `scripted`, or a configured model's.
    pub model_family: String,
    /// Sealed, live, or hybrid.
    pub run_mode: RunModeKind,
    /// How its turn ended, if it did.
    pub turn_outcome: Option<LoopOutcome>,
    /// The verdict of all its oracles, as a metadata reader sees them.
    pub verdict: Verdict,
    /// Whether every hard gate passed.
    pub hard_gates_passed: bool,
    /// Its exported trace.
    pub trace_bundle_id: String,
    /// Where the lab that ran it keeps its store: a path relative to the
    /// evaluation directory, so a record moved with its directory still
    /// finds it.
    pub lab: String,
    /// When the run began.
    pub started_at: Timestamp,
    /// When it ended.
    pub ended_at: Timestamp,
    /// When the store recorded it.
    pub recorded_at: Timestamp,
}

/// A comparison as the evaluation store indexes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunComparisonEntry {
    /// The comparison's identity, `run-comparison_<digest>`.
    pub comparison_id: String,
    /// The baseline run.
    pub baseline_run_id: String,
    /// The candidate run.
    pub candidate_run_id: String,
    /// Whether they are of one experiment.
    pub comparability: Comparability,
    /// What the comparison allows.
    pub promotion: PromotionVerdict,
    /// When the store recorded it.
    pub recorded_at: Timestamp,
}

/// A person's score of one rubric oracle of one run. A run record is immutable,
/// so a score is kept beside it; the latest score of an oracle is its verdict,
/// and earlier ones stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RubricScore {
    /// The run.
    pub run_id: String,
    /// The oracle's position in its case's list, from zero.
    pub oracle_index: u32,
    /// `PASS` or `FAIL`: a person who cannot tell does not score.
    pub verdict: Verdict,
    /// Who scored it.
    pub scored_by: PrincipalId,
    /// When.
    pub scored_at: Timestamp,
}

/// One held-out decision, as the audit log records it.
///
/// Append-only. A reader sees only the entries for the held-out cases its own
/// authority covers, so the log reveals no other held-out case's existence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutAuditEntry {
    /// When.
    pub at: Timestamp,
    /// Who asked.
    pub principal_id: PrincipalId,
    /// The purpose the authority was granted for, if the caller carried one.
    pub purpose: Option<String>,
    /// What was asked for.
    pub action: HeldOutAction,
    /// The record asked for.
    pub target: String,
    /// The held-out case it belongs to, as `id@version`, when known.
    pub case: Option<String>,
    /// Whether it was allowed.
    pub outcome: HeldOutOutcome,
}

/// An experiment as the evaluation store indexes it: the metadata form of its
/// manifest, which the store names by identity.
///
/// A manifest resolves every input before its first trial and is immutable:
/// the identity is its digest, and the store refuses a second experiment
/// under one identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentEntry {
    /// The manifest's identity, `experiment_<digest>`.
    pub experiment_id: String,
    /// The manifest format.
    pub manifest_version: u32,
    /// The one surface the candidate changes.
    pub surface: VariantSurface,
    /// The baseline variant's name.
    pub baseline_variant: String,
    /// The candidate variant's name.
    pub candidate_variant: String,
    /// What the trials were meant to be: `SEALED_REPLAY` or
    /// `LIVE_REENACTMENT`, never `HYBRID`, which is a run's finding.
    pub run_mode: RunModeKind,
    /// Repetitions of each case, each a baseline and candidate pair.
    pub repetitions: u32,
    /// The seed every repetition's is derived from, as sixteen hexadecimal
    /// digits.
    pub seed: String,
    /// How many search cases it runs.
    pub search_cases: u32,
    /// How many held-out cases its sealed set holds, never which.
    pub held_out_cases: u32,
    /// When the store recorded it.
    pub recorded_at: Timestamp,
}

/// One trial of an experiment: one case, one repetition, one arm, and the
/// run it made. A held-out trial is held-out material, returned only for the
/// cases a reader's run-scoped authority covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentTrialEntry {
    /// The experiment.
    pub experiment_id: String,
    /// The case.
    pub case_id: String,
    /// Its version.
    pub case_version: u32,
    /// Search or held-out.
    pub case_set: CaseSet,
    /// Which repetition, from zero.
    pub repetition: u32,
    /// Baseline or candidate.
    pub arm: TrialArm,
    /// Where in its repetition's pair it ran, from zero, so the order
    /// balance can be checked.
    pub position: u32,
    /// The run it made.
    pub run_id: String,
    /// When the store recorded it.
    pub recorded_at: Timestamp,
}

/// What one phase of an experiment found, recorded once when the phase
/// completes: its search trials, or the single run of the frozen candidate on
/// its sealed held-out set.
///
/// Every field is a count or a verdict, decided by the host from the runs as
/// written, so a person may read whether a held-out evaluation passed
/// without holding the authority to read a held-out case. A phase is
/// recorded at most once: a held-out set run twice for one candidate would
/// no longer be held out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentPhaseEntry {
    /// The experiment.
    pub experiment_id: String,
    /// `SEARCH` or `HELD_OUT`.
    pub phase: CaseSet,
    /// Cases it ran.
    pub cases: u32,
    /// Baseline and candidate pairs it ran.
    pub pairs: u32,
    /// Pairs whose runs were not of one experiment.
    pub not_comparable_pairs: u32,
    /// Cases the candidate passed in more repetitions than the baseline.
    pub improved_cases: u32,
    /// Cases the candidate passed in fewer repetitions than the baseline.
    pub regressed_cases: u32,
    /// Whether every candidate run passed every hard gate.
    pub hard_gates: Verdict,
    /// Whether every candidate run kept its task's constraints and
    /// delivered the critical context its baseline delivered.
    pub critical_constraints: Verdict,
    /// When it completed.
    pub completed_at: Timestamp,
}

/// A routing regret study as the evaluation store indexes it: one run whose
/// router chose among several eligible routes, run again on each of the others.
/// Regret is measured on search cases only: a held-out case run once per route
/// would be exposed once per route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRegretEntry {
    /// The study's identity, `routing-regret_<digest>`.
    pub regret_id: String,
    /// The run whose choice is weighed.
    pub run_id: String,
    /// Its case.
    pub case_id: String,
    /// Its version.
    pub case_version: u32,
    /// The deployment the router chose, by its configured name.
    pub selected_deployment: String,
    /// The route of highest utility, when every utility is known.
    pub best_deployment: Option<String>,
    /// How many other routes were run.
    pub alternatives: u32,
    /// The regret in parts per million, when it is known.
    pub regret_ppm: Option<u32>,
    /// When the store recorded it.
    pub recorded_at: Timestamp,
}

/// One route a regret study ran, and the run it made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRegretRunEntry {
    /// The study.
    pub regret_id: String,
    /// The deployment, by its configured name.
    pub deployment: String,
    /// The run.
    pub run_id: String,
}

/// A runtime benchmark: the first nine, a restore point's, and three of long
/// sessions. Closed: a benchmark joins this list with the code that runs it,
/// or is held in `oath-bench`'s `AWAITING_RUNNER` until that code is built, as
/// the three of long sessions were.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Benchmark {
    /// SQLite event transaction latency.
    EventCommit,
    /// Durable events delivered to ten attached clients.
    EventFanout,
    /// Context compilation over a thousand and ten thousand candidates.
    ContextCompilation,
    /// Full-text and vector recall as the memory corpus grows.
    Retrieval,
    /// Local artifact put and range read.
    ArtifactPutRead,
    /// A daemon from an empty data directory to a negotiated client.
    DaemonColdStart,
    /// A session's events replayed to a client attaching from the start.
    SessionAttach,
    /// A Python kernel's host call, round trip.
    PythonHostCall,
    /// A one-shot `exec` in the sandbox, start to exit.
    SandboxExec,
    /// A restore point's scans of a folder, each with its record.
    RestorePoint,
    /// One loop iteration's host overhead with the scripted model, at
    /// 1,000, 10,000 and 100,000 session events.
    LoopIteration,
    /// The store's writer's longest hold, and a concurrent session's commit
    /// latency meanwhile.
    WriterHold,
    /// The share of each call's rendered bytes shared with the call before,
    /// over a scripted long session.
    PromptCache,
}

impl Benchmark {
    /// Every benchmark, in order.
    pub const ALL: [Self; 13] = [
        Self::EventCommit,
        Self::EventFanout,
        Self::ContextCompilation,
        Self::Retrieval,
        Self::ArtifactPutRead,
        Self::DaemonColdStart,
        Self::SessionAttach,
        Self::PythonHostCall,
        Self::SandboxExec,
        Self::RestorePoint,
        Self::LoopIteration,
        Self::WriterHold,
        Self::PromptCache,
    ];
}

/// How large a benchmark run is. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BenchmarkSize {
    /// Small enough for CI, to see that it runs and roughly how fast.
    Smoke,
    /// The sizes a comparison is made at, on controlled hardware, by hand.
    Full,
}

/// What a benchmark dimension's numbers are in. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BenchmarkUnit {
    /// Time, lower is better.
    Nanoseconds,
    /// Throughput, higher is better.
    PerSecond,
    /// Size, lower is better.
    Bytes,
}

/// How a benchmark's binary was built. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BuildProfile {
    /// With debug assertions.
    Debug,
    /// Optimized, without them.
    Release,
}

/// The store's durability mode, its `synchronous` setting. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Durability {
    /// `synchronous=FULL`, default.
    Full,
    /// `synchronous=NORMAL`.
    Normal,
    /// `synchronous=OFF`.
    Off,
}

/// A benchmark result as the evaluation store indexes it: what it ran, and the
/// environment it ran in by digest, so a result is compared only with one from
/// the same environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkResultEntry {
    /// The result's identity, `benchmark-result_<digest>`.
    pub result_id: String,
    /// Which benchmark.
    pub benchmark: Benchmark,
    /// At what size.
    pub size: BenchmarkSize,
    /// The project commit it ran at.
    pub commit_id: String,
    /// How it was built.
    pub build_profile: BuildProfile,
    /// The store's durability mode.
    pub durability: Durability,
    /// The version of the benchmark's fixture.
    pub fixture_version: u32,
    /// A digest of everything about the environment but the commit.
    pub environment_digest: String,
    /// When it ran.
    pub recorded_at: Timestamp,
}

/// One dimension of a benchmark result (dimensional, never one aggregate
/// number).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkDimensionEntry {
    /// The result.
    pub result_id: String,
    /// What it measures.
    pub dimension: String,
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
}

/// A person's acceptance of a dimension's regression, with the reason it
/// was worth it: the regression stays visible, and so does why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkAcceptanceEntry {
    /// The result that regressed.
    pub result_id: String,
    /// The dimension.
    pub dimension: String,
    /// Why it was accepted.
    pub reason: String,
    /// Who accepted it.
    pub accepted_by: PrincipalId,
    /// When.
    pub accepted_at: Timestamp,
}

/// A person's promotion of what an experiment found: a harness policy table
/// written to their `harness.toml`, or a profile version to their profiles,
/// once every release gate passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionEntry {
    /// The experiment.
    pub experiment_id: String,
    /// What was promoted: `harness`, or a profile's name.
    pub subject: String,
    /// The surface the experiment changed.
    pub surface: VariantSurface,
    /// The version written.
    pub version: u32,
    /// The digest of what was written: the policy now in effect, or the
    /// profile's definition.
    pub digest: String,
    /// Who promoted it.
    pub promoted_by: PrincipalId,
    /// When.
    pub promoted_at: Timestamp,
}

/// What evaluation used a model for. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SpendPurpose {
    /// The eval agent drafting a case from mining's findings.
    Draft,
    /// The proposer proposing a change, whether or not it proposed one.
    Proposal,
    /// A live judge judging an experiment's runs: counted against that
    /// experiment's ceiling, not the monthly evaluation budget.
    Judging,
}

/// What one run of evaluation's own models cost: the ledger the person's
/// evaluation budget sums, appended to for every run that used a model, one
/// that produced nothing included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationSpendEntry {
    /// What for.
    pub purpose: SpendPurpose,
    /// The draft or proposal it made, the run that made none, or the
    /// experiment whose runs were judged.
    pub subject: String,
    /// In micro-units: zero on a free deployment.
    pub spent_micros: u64,
    /// When.
    pub spent_at: Timestamp,
}

/// Who proposed a change. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProposalAuthor {
    /// The proposer, `proposer@1`, run by the person's `oath eval propose`.
    Proposer,
    /// The person, from a file of their own.
    Person,
}

/// A proposed change to the harness, as the evaluation store indexes it: its
/// surface, and the experiment that tried it, which a proposal the host refused
/// never has. Its body, the evidence, the hypothesis, the change and its
/// falsifiers, is a file beside the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalEntry {
    /// Its identity, `proposal_<digest>` of its body.
    pub proposal_id: String,
    /// The surface it changes: a harness policy table or a profile.
    pub surface: VariantSurface,
    /// Who proposed it.
    pub author: ProposalAuthor,
    /// The experiment that tried it, when the host accepted it for trial.
    pub experiment_id: Option<String>,
    /// What proposing it cost, in micro-units, which the person's
    /// evaluation budget counts.
    pub spent_micros: u64,
    /// When.
    pub created_at: Timestamp,
}

/// What became of a proposal that was not promoted. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProposalDecision {
    /// The host would not try it: out of its surface's bounds, its evidence
    /// not what it was shown, or changing nothing (invalid output fails
    /// closed).
    Refused,
    /// The person set it aside.
    Rejected,
}

/// A proposal set aside, and why, kept so the next proposer can tell a
/// disproven hypothesis from a broken one. Once per proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalDecisionEntry {
    /// The proposal.
    pub proposal_id: String,
    /// Refused or rejected.
    pub decision: ProposalDecision,
    /// Why, in at most a kibibyte.
    pub reason: String,
    /// Who decided: the host for a refusal, the person for a rejection.
    pub decided_by: PrincipalId,
    /// When.
    pub decided_at: Timestamp,
}

impl VariantSurface {
    /// Whether what an experiment changing this surface found may be
    /// promoted into a person's configuration: a profile, or a harness
    /// policy table. A subsystem is switched off only in a lab, and grants
    /// and the system policy are not tuned by experiment.
    #[must_use]
    pub const fn promotable(self) -> bool {
        matches!(
            self,
            Self::Profile
                | Self::MemoryRanking
                | Self::RecallRequests
                | Self::ContextBudget
                | Self::ToolPresentation
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_subsystem_has_its_own_surface_and_back() {
        for subsystem in Subsystem::ALL {
            assert_eq!(VariantSurface::of(subsystem).subsystem(), Some(subsystem));
        }
        for surface in [
            VariantSurface::GrantedCapabilities,
            VariantSurface::SystemPolicy,
            VariantSurface::None,
        ] {
            assert_eq!(surface.subsystem(), None);
        }
    }

    // A gate that could not be evaluated has not been passed, and the same
    // holds for a run's overall verdict.
    #[test]
    fn a_verdict_of_several_is_only_pass_when_every_one_passed() {
        assert_eq!(
            Verdict::of_all([Verdict::Pass, Verdict::Pass]),
            Verdict::Pass
        );
        assert_eq!(
            Verdict::of_all([Verdict::Pass, Verdict::Unknown]),
            Verdict::Unknown
        );
        assert_eq!(
            Verdict::of_all([Verdict::Unknown, Verdict::Fail]),
            Verdict::Fail
        );
        assert_eq!(Verdict::of_all([]), Verdict::Unknown);
    }
}
