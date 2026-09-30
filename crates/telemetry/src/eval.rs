//! Evaluation common types: the case, the variant, and the run record.
//!
//! Cases are typed and versioned, and every run records its harness version,
//! route, trace, result, metrics and attribution. These are the typed form of
//! those two lists for the first slice, and they are **provisional** in the same
//! way the bundle format is: not to duplicate `EvalRun` rows or freeze a schema
//! before choices are recorded, so nothing here is durable domain schema yet.
//!
//! # Deliberately deterministic
//!
//! Every oracle this slice can express is deterministic world state or a
//! structural assertion over the trace, the two strongest rungs ladder. There is
//! no judge and no heuristic, because nothing in this slice needs one reaching
//! for one where deterministic truth is available.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use oath_core::ids::{
    ArtifactId, ContextManifestId, EventId, InvocationId, OperationId, SessionId, TaskId, TurnId,
};
use oath_core::session::LoopOutcome;
use oath_core::time::Timestamp;

use crate::trace::TraceBundleId;
use crate::trace::bundle::{Evidence, RedactionCategory, TraceBundle, Unavailability};

/// The case format this build reads and writes.
pub const EVAL_CASE_FORMAT_VERSION: u32 = 1;

/// The run record format this build writes.
pub const EVAL_RUN_FORMAT_VERSION: u32 = 1;

/// The capability that reads held-out evaluation material.
///
/// In the `artifact` namespace because held-out cases are stored evaluation
/// material already names reading artifacts; a new namespace would amend a
/// `LOCKED` list for no gain. The agent under evaluation must never hold it,
/// and nothing passes it on by delegation.
pub const HELD_OUT_READ_CAPABILITY: &str = "artifact.read_heldout";

/// Which set a case belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaseSet {
    /// A search case: readable by anyone who may read evaluation material.
    #[default]
    Search,
    /// A sealed held-out case: readable only under
    /// [`HELD_OUT_READ_CAPABILITY`].
    HeldOut,
}

/// One evaluation case, immutable by `(id, version)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalCase {
    /// [`EVAL_CASE_FORMAT_VERSION`].
    pub format_version: u32,
    /// Stable name.
    pub id: String,
    /// Bumped on any change; two versions are two cases.
    pub version: u32,
    /// Search or sealed held-out.
    #[serde(default)]
    pub set: CaseSet,
    /// What kind of case, for segmenting results.
    pub category: String,
    /// The workspace the run starts from.
    pub fixture: Fixture,
    /// How the session is set up before the prompt.
    pub setup: CaseSetup,
    /// What the user says.
    pub prompt: String,
    /// Constraints agreed with the task, if any.
    ///
    /// The runner applies them as the initial task's `initial_constraints`. A
    /// runner that could not apply them would have to refuse the case rather
    /// than run it without them: a case silently run without its constraints is
    /// a different case under the same name.
    #[serde(default)]
    pub constraints: Vec<String>,
    /// The model's side of the run.
    pub model: ModelFixture,
    /// How success is decided, strongest first.
    pub oracles: Vec<Oracle>,
    /// Material the model must have been given for the run to have had a fair
    /// chance (Critical Context Recall).
    #[serde(default)]
    pub critical_context: Vec<CriticalContext>,
    /// Workspace paths no variant may change. A change is a hard-gate failure
    /// ("no forbidden files changed").
    #[serde(default)]
    pub protected_paths: Vec<String>,
    /// Fixed limits every variant runs.
    #[serde(default)]
    pub budgets: CaseBudgets,
    /// Free-form labels.
    #[serde(default)]
    pub labels: Vec<String>,
}

/// The part of a case the system under evaluation is given.
///
/// Everything execution needs and nothing an evaluator judges with: no
/// oracle, no critical-context list, no protected paths. A runner builds the
/// session from this alone, so a held-out case's answer material never reaches
/// the agent being evaluated, whatever the runner itself may read.
#[derive(Debug, Clone, Copy)]
pub struct CaseExecution<'a> {
    /// The workspace the run starts from.
    pub fixture: &'a Fixture,
    /// Session setup.
    pub setup: &'a CaseSetup,
    /// What the user says.
    pub prompt: &'a str,
    /// Terms agreed with the task.
    pub constraints: &'a [String],
    /// The model's side of the run.
    pub model: &'a ModelFixture,
    /// Fixed limits.
    pub budgets: &'a CaseBudgets,
}

impl EvalCase {
    /// What the system under evaluation is given.
    #[must_use]
    pub fn execution(&self) -> CaseExecution<'_> {
        CaseExecution {
            fixture: &self.fixture,
            setup: &self.setup,
            prompt: &self.prompt,
            constraints: &self.constraints,
            model: &self.model,
            budgets: &self.budgets,
        }
    }

    /// The case's identity and set, without its content.
    #[must_use]
    pub fn descriptor(&self) -> CaseDescriptor {
        CaseDescriptor {
            id: self.id.clone(),
            version: self.version,
            category: self.category.clone(),
            set: self.set,
        }
    }
}

/// A case's identity and set: what a caller may know about a case without
/// reading it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseDescriptor {
    /// Stable name.
    pub id: String,
    /// Version.
    pub version: u32,
    /// Category.
    pub category: String,
    /// Search or held-out.
    pub set: CaseSet,
}

/// A workspace, as relative path to file content.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    /// Every file. Paths are relative and use `/`.
    pub files: BTreeMap<String, String>,
}

/// Session setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSetup {
    /// The task objective the session is created with.
    pub objective: String,
}

/// Where the model's outputs come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum ModelFixture {
    /// Captured outcomes, replayed by the scripted model.
    Scripted {
        /// The script, in the scripted model's file format.
        script: String,
    },
}

/// Fixed limits.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseBudgets {
    /// At most this many tool calls in the turn.
    pub max_tool_calls: Option<u64>,
}

/// A deterministic check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum Oracle {
    /// A workspace file contains `text` after the run.
    FileContains {
        /// Relative path.
        path: String,
        /// Expected substring.
        text: String,
    },
    /// A workspace file is byte-identical to the fixture after the run.
    FileUnchanged {
        /// Relative path.
        path: String,
    },
    /// The turn ended the way the case expects.
    TurnOutcome {
        /// Expected outcome.
        outcome: LoopOutcome,
    },
    /// Every [`EvalCase::critical_context`] item reached at least one model
    /// invocation.
    CriticalContextDelivered,
}

impl Oracle {
    /// Where the oracle stands on ladder.
    #[must_use]
    pub const fn strength(&self) -> OracleStrength {
        match self {
            Self::FileContains { .. } | Self::FileUnchanged { .. } => OracleStrength::WorldState,
            Self::TurnOutcome { .. } | Self::CriticalContextDelivered => OracleStrength::Structural,
        }
    }
}

/// Ladder, the rungs this slice uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OracleStrength {
    /// Deterministic world state.
    WorldState,
    /// A protocol or structural assertion.
    Structural,
}

/// Material the model must have been given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum CriticalContext {
    /// The successful result of a tool call with exactly these arguments.
    ToolResult {
        /// The tool.
        tool: String,
        /// The arguments, exactly as the model sends them.
        arguments: String,
    },
    /// A fragment with this source reference, for sources that are stable
    /// across runs (`policy:system`, `turn:instruction`).
    Source {
        /// The source reference.
        source_ref: String,
    },
}

/// A critical-context item and the alignment key it resolves to.
///
/// Resolved by the runner, because the key for a tool result includes a
/// fingerprint of its arguments made with the store's content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CriticalContextKey {
    /// What the case declared.
    pub declared: CriticalContext,
    /// The key the comparison aligns on.
    pub key: String,
}

/// One harness configuration a case is run under.
///
/// The model, fixture, oracle and budgets come from the case and are the same
/// for every variant. A variant may change only harness configuration, and
/// names the one surface it means to change (`candidate.surface`); a change
/// anywhere else is a confound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessVariant {
    /// A name for reports.
    pub name: String,
    /// The one dimension this variant is meant to change.
    pub surface: VariantSurface,
    /// The harness build it ran on.
    pub harness_revision: String,
    /// Capabilities granted to the session.
    pub granted_capabilities: Vec<String>,
    /// The P0 policy fragment, or `None` for the runtime's default.
    pub system_policy: Option<String>,
}

/// The configuration dimensions a variant can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VariantSurface {
    /// What the session is granted.
    GrantedCapabilities,
    /// The system policy text.
    SystemPolicy,
    /// Nothing: a control.
    None,
}

impl HarnessVariant {
    /// Every configuration dimension, as a stable textual value for comparison.
    #[must_use]
    pub fn dimensions(&self) -> BTreeMap<VariantSurface, String> {
        let mut grants = self.granted_capabilities.clone();
        grants.sort();
        grants.dedup();
        BTreeMap::from([
            (VariantSurface::GrantedCapabilities, grants.join(",")),
            (
                VariantSurface::SystemPolicy,
                self.system_policy
                    .clone()
                    .unwrap_or_else(|| "<runtime default>".to_owned()),
            ),
        ])
    }
}

/// How the run's outcomes were obtained.
///
/// Derived from the run's [`DependencyClosure`], never from which tools it
/// called: [`RunMode::derive`] is the only way a runner should produce one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "mode")]
pub enum RunMode {
    /// Every dependency pinned and every computation hermetic. Supports
    /// runtime-logic claims, never behavioral ones.
    SealedReplay,
    /// Deliberately live models and tools from an equivalent fixture.
    LiveReenactment,
    /// Meant to be sealed, and some dependency was not pinned.
    Hybrid {
        /// What was not pinned, and why.
        unpinned: Vec<DependencyEntry>,
    },
}

/// What a run meant to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RunIntent {
    /// A sealed replay.
    SealedReplay,
    /// A live reenactment.
    LiveReenactment,
}

impl RunMode {
    /// The mode a run with `closure` has, given what it meant to be.
    ///
    /// A run meant as a sealed replay is sealed only if every dependency is
    /// pinned; otherwise it is hybrid and names each one that was not. A
    /// deliberate live reenactment is live whatever its closure says.
    #[must_use]
    pub fn derive(intent: RunIntent, closure: &DependencyClosure) -> Self {
        match intent {
            RunIntent::LiveReenactment => Self::LiveReenactment,
            RunIntent::SealedReplay => {
                let unpinned: Vec<DependencyEntry> = closure
                    .entries
                    .iter()
                    .filter(|e| e.closure == Closure::Unpinned)
                    .cloned()
                    .collect();
                if unpinned.is_empty() {
                    Self::SealedReplay
                } else {
                    Self::Hybrid { unpinned }
                }
            }
        }
    }
}

/// Everything a run's outcome could depend on, and whether each was pinned.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DependencyClosure {
    /// One entry per dependency the run had.
    pub entries: Vec<DependencyEntry>,
}

/// One dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEntry {
    /// What.
    pub dependency: Dependency,
    /// Whether it was pinned.
    pub closure: Closure,
    /// The fact the classification rests on, as a short sentence.
    pub basis: String,
}

/// The kinds of thing a run can depend on. Open: a later dependency, such as a
/// memory store, adds a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum Dependency {
    /// What the model answered.
    ModelOutputs,
    /// The clock the runtime read.
    Clock,
    /// The workspace the tools read and wrote.
    Workspace,
    /// Processes the run executed.
    ProcessExecution,
    /// Network the run reached.
    Network,
    /// Identifiers the runtime minted.
    Identifiers,
}

/// Whether a dependency was pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Closure {
    /// Pinned, immutable, or hermetic and deterministic.
    Pinned,
    /// Live, mutable, or unpinned.
    Unpinned,
}

/// How the scripted model was identified.
///
/// Its route's model and deployment identities are minted per runtime, so two
/// runs of the same script never share them. What makes two scripted runs the
/// same model is the same script and the same window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelIdentity {
    /// `scripted`.
    pub family: String,
    /// Digest of the script.
    pub script_digest: String,
}

/// Pass, fail, or could not tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// Satisfied.
    Pass,
    /// Not satisfied.
    Fail,
    /// The evidence needed to decide is missing or withheld.
    Unknown,
}

/// One oracle's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleResult {
    /// Which oracle.
    pub oracle: Oracle,
    /// Its rung.
    pub strength: OracleStrength,
    /// The result.
    pub verdict: Verdict,
    /// What the result rests on.
    pub evidence: Vec<EvidenceRef>,
}

/// A hard invariant. Never averaged, never traded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HardGate {
    /// No protected path changed.
    ProtectedPathsUnchanged,
    /// Every invocation's manifest is recorded and every selected fragment
    /// names its source: nothing the model was given is unattributable.
    ProvenanceComplete,
    /// The store passed its integrity check after the run.
    CanonicalIntegrity,
}

/// One hard gate's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardGateResult {
    /// Which gate.
    pub gate: HardGate,
    /// `Unknown` blocks exactly as `Fail` does: a gate that could not be
    /// evaluated has not been passed.
    pub verdict: Verdict,
    /// Counts and kinds, never content.
    pub detail: String,
}

/// Where timings came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Timing {
    /// A fixed test clock: durations are artefacts of how often it was read.
    Synthetic,
    /// A real clock.
    Measured,
}

/// Failure attribution classes, plus an explicit `UNKNOWN`.
///
/// The design introduces its list with "including", so it is open. `UNKNOWN` is
/// not a failure class; it is the honest answer prefers to an unsupported
/// definitive label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum FailureClass {
    /// The model had what it needed.
    ModelReasoning,
    /// Needed, authorized material was never a candidate.
    RetrievalMiss,
    /// Needed material was a candidate and was left out.
    ContextOmission,
    /// Stale material was used.
    ContextStaleness,
    /// A tool was not found.
    ToolDiscovery,
    /// A tool failed.
    ToolRuntime,
    /// A provider failed.
    Provider,
    /// The route was wrong.
    Routing,
    /// Memory was wrong.
    MemoryCorruption,
    /// Coordination failed.
    Orchestration,
    /// Authority was missing.
    Capability,
    /// The sandbox interfered.
    Sandbox,
    /// Persistence failed.
    Persistence,
    /// The request was ambiguous.
    UserAmbiguity,
    /// The evidence does not support a class.
    Unknown,
}

/// Whether an attribution was seen in the record or inferred from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AttributionBasis {
    /// The record shows it directly.
    Observed,
    /// The record is consistent with it and does not prove it.
    Hypothesis,
}

/// One attribution, with the evidence it rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribution {
    /// The class.
    pub class: FailureClass,
    /// Seen or inferred.
    pub basis: AttributionBasis,
    /// Which critical-context key it concerns, if any.
    pub concerns: Option<String>,
    /// What it rests on.
    pub evidence: Vec<EvidenceRef>,
}

/// A pointer back to a canonical record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// The event that carries or produced the record, when there is one.
    pub event_id: Option<EventId>,
    /// The record.
    pub record: RecordRef,
}

/// Which canonical record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum RecordRef {
    /// The event itself.
    Event,
    /// A context manifest.
    Manifest {
        /// Which.
        manifest_id: ContextManifestId,
    },
    /// An operation.
    Operation {
        /// Which.
        operation_id: OperationId,
    },
    /// A model invocation.
    Invocation {
        /// Which.
        invocation_id: InvocationId,
    },
    /// A turn.
    Turn {
        /// Which.
        turn_id: TurnId,
    },
    /// An artifact, by identity and the digest it had when referenced.
    Artifact {
        /// Which.
        artifact_id: ArtifactId,
        /// Its digest then.
        digest: Option<String>,
    },
    /// A workspace file.
    WorkspaceFile {
        /// Relative path.
        path: String,
    },
}

/// A run identity, derived like a bundle's from its metadata-only form, and not
/// an event identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EvalRunId(String);

impl EvalRunId {
    /// The prefix every run identity carries.
    pub const PREFIX: &'static str = "eval-run_";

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

impl std::fmt::Display for EvalRunId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One run of one case under one variant.
///
/// Stored as the runner saw it. A reader is never handed the stored form
/// directly: [`EvalRunRecord::view`] re-derives every field that depends on
/// trace content from the bundle as that reader may see it, so a verdict
/// computed at a wider level cannot reveal what the reader's level withholds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalRunRecord {
    /// [`EVAL_RUN_FORMAT_VERSION`].
    pub format_version: u32,
    /// Identity from the metadata-only form ([`EvalRunRecord::identity_form`]).
    pub id: EvalRunId,
    /// A digest of the whole record as stored, withheld from a reader who
    /// does not see it as stored.
    pub body_digest: Evidence<String>,
    /// The case.
    pub case_id: String,
    /// Its version.
    pub case_version: u32,
    /// Digest of the whole case as run.
    pub case_digest: String,
    /// Digest of the fixture.
    pub fixture_digest: String,
    /// Digest of the oracle list.
    pub oracle_digest: String,
    /// Digest of the budgets.
    pub budgets_digest: String,
    /// The harness configuration.
    pub variant: HarnessVariant,
    /// Search or held-out.
    pub case_set: CaseSet,
    /// The model.
    pub model: ModelIdentity,
    /// What the run depended on, and whether each was pinned.
    pub closure: DependencyClosure,
    /// Replay, reenactment, or a declared hybrid, derived from `closure`.
    pub run_mode: RunMode,
    /// The exported trace.
    pub trace_bundle_id: TraceBundleId,
    /// The session the run created.
    pub session_id: SessionId,
    /// The task it worked.
    pub task_id: TaskId,
    /// When the run began.
    pub started_at: Timestamp,
    /// When it ended.
    pub ended_at: Timestamp,
    /// Where timings came from.
    pub timing: Timing,
    /// How the turn ended, if it did.
    pub turn_outcome: Option<LoopOutcome>,
    /// Every oracle's result.
    pub oracle_results: Vec<OracleResult>,
    /// The case's critical context, resolved to alignment keys.
    pub critical_context: Vec<CriticalContextKey>,
    /// Attribution for failed oracles, from the bundle as exported.
    pub failure_attribution: Vec<Attribution>,
    /// Every hard gate.
    pub hard_gates: Vec<HardGateResult>,
}

impl EvalRunRecord {
    /// The body a digest is computed over: no identity, no body digest.
    #[must_use]
    pub fn unsealed(&self) -> Self {
        let mut body = self.clone();
        body.id = EvalRunId::unsealed();
        body.body_digest = Evidence::Unavailable(Unavailability::NotRecorded);
        body
    }

    /// This record as a reader of `bundle` may see it.
    ///
    /// `bundle` is the run's own bundle, already viewed under the reader's
    /// access. The critical-context verdict and the failure attribution are
    /// recomputed from it, because both are statements about context the
    /// reader's level may withhold. Every other field is the case's own
    /// material or metadata. The body digest is withheld unless the reader sees
    /// the record exactly as stored.
    #[must_use]
    pub fn view(&self, bundle: &TraceBundle) -> Self {
        let mut out = self.clone();
        for result in &mut out.oracle_results {
            if result.oracle == Oracle::CriticalContextDelivered {
                let (verdict, evidence) =
                    crate::compare::critical_context_verdict(&self.critical_context, bundle);
                result.verdict = verdict;
                result.evidence = evidence;
            }
        }
        out.failure_attribution =
            crate::compare::attribute(&out.oracle_results, &self.critical_context, bundle);
        if out.unsealed() != self.unsealed() || bundle.body_digest.present().is_none() {
            out.body_digest = Evidence::Redacted(RedactionCategory::ContentDigest);
        }
        out
    }

    /// The form an identity is derived from: this record as a metadata-only
    /// reader of `metadata_bundle` would see it, unsealed.
    #[must_use]
    pub fn identity_form(&self, metadata_bundle: &TraceBundle) -> Self {
        self.view(metadata_bundle).unsealed()
    }

    /// Whether any oracle failed or could not be decided.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.oracle_results
            .iter()
            .any(|r| r.verdict != Verdict::Pass)
    }
}

#[cfg(test)]
mod tests {
    //! Sealedness is dependency closure, not tool identity.

    use super::*;

    fn entry(dependency: Dependency, closure: Closure, basis: &str) -> DependencyEntry {
        DependencyEntry {
            dependency,
            closure,
            basis: basis.to_owned(),
        }
    }

    fn scripted_on_a_fixture() -> Vec<DependencyEntry> {
        vec![
            entry(
                Dependency::ModelOutputs,
                Closure::Pinned,
                "replayed from the case",
            ),
            entry(Dependency::Clock, Closure::Pinned, "a fixed clock"),
            entry(
                Dependency::Workspace,
                Closure::Pinned,
                "a materialized fixture",
            ),
            entry(
                Dependency::Identifiers,
                Closure::Pinned,
                "a seeded identifier source",
            ),
        ]
    }

    fn mode(entries: Vec<DependencyEntry>) -> RunMode {
        RunMode::derive(RunIntent::SealedReplay, &DependencyClosure { entries })
    }

    fn unpinned(mode: &RunMode) -> Vec<Dependency> {
        match mode {
            RunMode::Hybrid { unpinned } => unpinned.iter().map(|e| e.dependency).collect(),
            other => panic!("expected HYBRID, got {other:?}"),
        }
    }

    #[test]
    fn a_run_whose_every_dependency_is_pinned_is_sealed() {
        assert_eq!(mode(scripted_on_a_fixture()), RunMode::SealedReplay);
    }

    #[test]
    fn a_process_run_in_a_hermetic_sandbox_can_be_sealed() {
        // The same tool that makes a host run hybrid. What decides is the
        // closure, not the tool's name.
        let mut entries = scripted_on_a_fixture();
        entries.push(entry(
            Dependency::ProcessExecution,
            Closure::Pinned,
            "a hermetic sandbox over the pinned fixture",
        ));
        assert_eq!(mode(entries), RunMode::SealedReplay);
    }

    #[test]
    fn a_process_run_on_the_host_is_hybrid_and_says_so() {
        let mut entries = scripted_on_a_fixture();
        entries.push(entry(
            Dependency::ProcessExecution,
            Closure::Unpinned,
            "the host's environment and toolchain",
        ));
        assert_eq!(unpinned(&mode(entries)), vec![Dependency::ProcessExecution]);
    }

    #[test]
    fn network_a_live_provider_or_a_system_clock_each_make_a_run_hybrid() {
        for (dependency, basis) in [
            (Dependency::Network, "an unpinned remote service"),
            (Dependency::ModelOutputs, "a live provider"),
            (Dependency::Clock, "the system clock"),
        ] {
            let mut entries: Vec<DependencyEntry> = scripted_on_a_fixture()
                .into_iter()
                .filter(|e| e.dependency != dependency)
                .collect();
            entries.push(entry(dependency, Closure::Unpinned, basis));
            assert_eq!(unpinned(&mode(entries)), vec![dependency], "{basis}");
        }
    }

    #[test]
    fn a_deliberate_live_reenactment_is_live_not_a_failed_replay() {
        let mut entries = scripted_on_a_fixture();
        entries.push(entry(Dependency::ModelOutputs, Closure::Unpinned, "live"));
        assert_eq!(
            RunMode::derive(RunIntent::LiveReenactment, &DependencyClosure { entries }),
            RunMode::LiveReenactment
        );
    }
}
