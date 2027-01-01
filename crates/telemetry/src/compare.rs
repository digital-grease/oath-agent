//! Comparing two runs of one case.
//!
//! # Alignment is semantic, never positional
//!
//! Align by semantic decision, not by assuming turn N or tool call N is equivalent
//! between divergent runs. A context fragment's `source_ref` embeds run-local
//! identities, such as an operation's id or a task's id, so the raw string never
//! matches across runs. [`source_key`] maps it to a key that can:
//!
//! ```text
//! operation:<id> (<tool>)   →  tool-result:<tool>:<arguments fingerprint>
//!                               tool-error:<tool>:<arguments fingerprint>
//!                               tool-unsettled:<tool>:<arguments fingerprint>
//! task:<this run's task>/x  →  task/x
//! anything else             →  itself
//! ```
//!
//! The outcome is part of the key because the same call succeeding and failing
//! puts different material in front of the model: a denied `inspect.file`
//! still yields a fragment, and it is the error, not the file. Where the
//! fingerprint is withheld from this reader the fragment cannot be aligned, and
//! everything that depends on it is reported unavailable rather than guessed.
//! The fingerprint is a digest of the arguments' canonical form under trace
//! projection 2 (`crate::trace::bundle::TRACE_PROJECTION_VERSION`), so the
//! same call written two ways aligns; two bundles of different projections
//! are never compared.
//!
//! A critical file read (`crate::eval::CriticalContext::FileRead`) aligns on
//! `file-read:` and what it names, the same in every run, and stands where
//! the furthest of the reads that showed it in each run did; critical lines
//! (`crate::eval::CriticalContext::LinesShown`) align on `lines-shown:` and
//! stand alike, where the furthest of the reads and searches that showed them
//! did.
//!
//! These are [`ALIGNMENT_RULES_VERSION`] 1, and provisional: lists the comparator's
//! alignment rules as an open choice, these as this slice's answer.
//!
//! # Four answers, not two
//!
//! Every aligned row is `SAME`, `CHANGED`, `UNAVAILABLE` or `NOT_COMPARABLE`. A row
//! whose evidence is missing on either side is `UNAVAILABLE`, never `SAME` and never
//! `CHANGED`: comparing a record with an absence would manufacture a finding.
//!
//! # A hard gate is not a score
//!
//! [`PromotionDecision`] checks the candidate's hard gates before anything
//! else and blocks on any that is not a pass, whatever the task success or the
//! cost did. Improvements are listed beside that verdict; they are never weighed
//! against it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use oath_core::context::{CandidateCoverage, Fidelity};
use oath_core::ids::{OperationId, SessionId, TaskId};
use oath_core::operation::OperationStatus;
use oath_core::session::LoopOutcome;
use oath_core::task::TaskStatus;

use crate::eval::{
    Attribution, AttributionBasis, CriticalContextKey, EvalRunId, EvalRunRecord, EvidenceRef,
    FailureClass, HardGateResult, OracleResult, RecordRef, RunMode, Timing, VariantSurface,
    Verdict,
};
use crate::metrics::{Direction, Measure, MetricDelta, MetricName};
use crate::redaction::TraceVisibility;
use crate::trace::bundle::{
    AuthorityDecisionTrace, Completeness, Evidence, Gap, ManifestTrace, Metric, ToolOutcomeTrace,
    TraceBundle, TraceBundleId,
};

/// The comparison format this build writes: 2 adds each metric's
/// alignment and the subsystems in effect as identity dimensions.
pub const COMPARISON_FORMAT_VERSION: u32 = 2;

/// The alignment rules in the module notes.
pub const ALIGNMENT_RULES_VERSION: u32 = 1;

// --------------------------------------------------------------------------------
// Alignment keys
// --------------------------------------------------------------------------------

/// The key a critical tool result aligns on.
#[must_use]
pub fn tool_result_key(tool: &str, arguments_fingerprint: &str) -> String {
    format!("tool-result:{tool}:{arguments_fingerprint}")
}

/// The run-independent key for `source_ref` within `bundle`, if it has one
/// this reader may compute.
#[must_use]
pub fn source_key(bundle: &TraceBundle, source_ref: &str) -> Option<String> {
    if let Some(rest) = source_ref.strip_prefix("operation:") {
        let id_text = rest.split_once(' ').map_or(rest, |(id, _)| id);
        let operation_id: OperationId = id_text.parse().ok()?;
        let call = bundle
            .activity
            .tool_calls
            .iter()
            .find(|c| c.operation_id == operation_id)?;
        let fingerprint = call.arguments_fingerprint.present()?;
        let outcome = match call.outcome {
            ToolOutcomeTrace::Completed { .. } => "tool-result",
            ToolOutcomeTrace::Failed { .. } => "tool-error",
            ToolOutcomeTrace::Unsettled => "tool-unsettled",
        };
        return Some(format!("{outcome}:{}:{fingerprint}", call.tool_name));
    }
    if let Some(rest) = source_ref.strip_prefix("task:")
        && let Some((task, part)) = rest.split_once('/')
        && task == bundle.source.task_id.to_string()
    {
        return Some(format!("task/{part}"));
    }
    Some(source_ref.to_owned())
}

// --------------------------------------------------------------------------------
// Context status per run
// --------------------------------------------------------------------------------

/// Where one source stood in one run's compilations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "status")]
pub enum SourceStatus {
    /// Given to at least one invocation, at the most complete fidelity listed.
    Selected {
        /// The fidelity.
        fidelity: Fidelity,
    },
    /// A candidate, and left out of every compilation it was a candidate for.
    Excluded,
    /// Not a candidate for any compilation, and every compilation's candidate
    /// record is known to be whole.
    NotCandidate,
    /// The record cannot say.
    Unknown {
        /// Why not.
        reason: UnknownReason,
    },
}

/// Why a source's status cannot be read from the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UnknownReason {
    /// Some source or fingerprint is withheld from this reader.
    Withheld,
    /// Some excluded entry never recorded its source.
    SourceNotRecorded,
    /// Some excluded list is sampled or of unknown coverage.
    CoverageIncomplete,
    /// Some compilation's manifest could not be read, or its event was removed.
    ManifestMissing,
}

#[derive(Debug, Default)]
struct RunContext {
    /// Whether the bundle is seen at `FULL`, where a read item's reads are
    /// every one the run made, never a list some were withheld from.
    full: bool,
    selected: BTreeMap<String, (Fidelity, Vec<EvidenceRef>)>,
    excluded: BTreeMap<String, Vec<EvidenceRef>>,
    /// Why "absent from both lists" cannot be read as "not a candidate", if it
    /// cannot. The first reason found wins; any one is enough.
    incomplete: Option<UnknownReason>,
    tokens_selected: u64,
}

fn manifest_ref(m: &ManifestTrace) -> EvidenceRef {
    EvidenceRef {
        event_id: Some(m.event_id),
        record: RecordRef::Manifest {
            manifest_id: m.manifest_id,
        },
    }
}

fn run_context(bundle: &TraceBundle) -> RunContext {
    let mut ctx = RunContext {
        full: bundle.access.visibility == TraceVisibility::Full,
        ..RunContext::default()
    };
    let note = |ctx: &mut RunContext, reason: UnknownReason| {
        ctx.incomplete.get_or_insert(reason);
    };
    for gap in &bundle.source_integrity.gaps {
        if matches!(
            gap,
            Gap::ManifestMissing { .. } | Gap::SourceEventsRemoved { .. }
        ) {
            note(&mut ctx, UnknownReason::ManifestMissing);
        }
    }
    for manifest in &bundle.context.manifests {
        if manifest.coverage != CandidateCoverage::Complete {
            note(&mut ctx, UnknownReason::CoverageIncomplete);
        }
        for selected in &manifest.selected {
            ctx.tokens_selected = ctx.tokens_selected.saturating_add(selected.token_cost);
            let key = match &selected.source {
                Evidence::Present(source) => source_key(bundle, source),
                Evidence::Redacted(_) => None,
                Evidence::Unavailable(_) => {
                    note(&mut ctx, UnknownReason::SourceNotRecorded);
                    continue;
                }
            };
            let Some(key) = key else {
                note(&mut ctx, UnknownReason::Withheld);
                continue;
            };
            let entry = ctx
                .selected
                .entry(key)
                .or_insert((selected.fidelity, Vec::new()));
            entry.0 = entry.0.max(selected.fidelity);
            entry.1.push(manifest_ref(manifest));
        }
        for excluded in &manifest.excluded {
            let key = match &excluded.source {
                Evidence::Present(source) => source_key(bundle, source),
                Evidence::Redacted(_) => None,
                Evidence::Unavailable(_) => {
                    note(&mut ctx, UnknownReason::SourceNotRecorded);
                    continue;
                }
            };
            let Some(key) = key else {
                note(&mut ctx, UnknownReason::Withheld);
                continue;
            };
            ctx.excluded
                .entry(key)
                .or_default()
                .push(manifest_ref(manifest));
        }
    }
    ctx
}

impl RunContext {
    /// Where a critical item stood: a read item where the furthest of the
    /// reads that showed what it names did, delivered before undecided,
    /// undecided before left out, left out before never a candidate, a read
    /// given to a model at less than `FULL` fidelity, a gist or a pointer,
    /// as a stale read is, counting as left out, since none of its lines
    /// reached the model; one no read showed, never a candidate where the
    /// run's reads are all known, at `FULL` or on a whole record, and
    /// undecided otherwise. Every other item where its key did.
    fn item_status(&self, item: &CriticalContextKey) -> (SourceStatus, Vec<EvidenceRef>) {
        if !item.declared.is_shown_by_tools() {
            return self.status(&item.key);
        }
        let shown = |(status, evidence): (SourceStatus, Vec<EvidenceRef>)| match status {
            SourceStatus::Selected { fidelity } if fidelity < Fidelity::Full => {
                (SourceStatus::Excluded, evidence)
            }
            other => (other, evidence),
        };
        let rank = |status: &SourceStatus| match status {
            SourceStatus::Selected { .. } => 0,
            SourceStatus::Unknown { .. } => 1,
            SourceStatus::Excluded => 2,
            SourceStatus::NotCandidate => 3,
        };
        let best = item
            .satisfied_by
            .iter()
            .map(|key| shown(self.status(key)))
            .min_by_key(|(status, _)| rank(status));
        match (best, self.incomplete) {
            (Some(found), _) => found,
            (None, Some(reason)) if !self.full => (SourceStatus::Unknown { reason }, Vec::new()),
            (None, _) => (SourceStatus::NotCandidate, Vec::new()),
        }
    }

    fn status(&self, key: &str) -> (SourceStatus, Vec<EvidenceRef>) {
        if let Some((fidelity, evidence)) = self.selected.get(key) {
            return (
                SourceStatus::Selected {
                    fidelity: *fidelity,
                },
                evidence.clone(),
            );
        }
        if let Some(evidence) = self.excluded.get(key) {
            return (SourceStatus::Excluded, evidence.clone());
        }
        match self.incomplete {
            Some(reason) => (SourceStatus::Unknown { reason }, Vec::new()),
            None => (SourceStatus::NotCandidate, Vec::new()),
        }
    }
}

/// Where each critical item stood in `bundle`, and the oracle verdict that
/// follows: pass only if every item reached an invocation, fail if any
/// provably did not, unknown otherwise.
#[must_use]
pub fn critical_context_verdict(
    keys: &[CriticalContextKey],
    bundle: &TraceBundle,
) -> (Verdict, Vec<EvidenceRef>) {
    let ctx = run_context(bundle);
    let mut verdict = Verdict::Pass;
    let mut evidence = Vec::new();
    for key in keys {
        let (status, refs) = ctx.item_status(key);
        evidence.extend(refs);
        match status {
            SourceStatus::Selected { .. } => {}
            SourceStatus::Excluded | SourceStatus::NotCandidate => verdict = Verdict::Fail,
            SourceStatus::Unknown { .. } => {
                if verdict == Verdict::Pass {
                    verdict = Verdict::Unknown;
                }
            }
        }
    }
    (verdict, evidence)
}

/// Whether each critical item reached a model call, in order: delivered,
/// left out or never a candidate, or not known from what `bundle` shows.
#[must_use]
pub fn critical_delivered(keys: &[CriticalContextKey], bundle: &TraceBundle) -> Vec<Option<bool>> {
    let ctx = run_context(bundle);
    keys.iter()
        .map(|key| match ctx.item_status(key).0 {
            SourceStatus::Selected { .. } => Some(true),
            SourceStatus::Excluded | SourceStatus::NotCandidate => Some(false),
            SourceStatus::Unknown { .. } => None,
        })
        .collect()
}

/// Attribute a failed run's failure from what `bundle` shows.
///
/// Observation and hypothesis are kept apart. Excluded critical material is an
/// observed `CONTEXT_OMISSION`; material that was never a candidate is an
/// observed `RETRIEVAL_MISS` only when nothing suggests it was unauthorized,
/// and a recorded denial makes `CAPABILITY` a hypothesis instead. The denial
/// itself is observed, and cited by the operation it names, but that it is
/// *why* the material never became a candidate is an inference, and a plausible
/// inference is not an observation. Material that was given to the model makes
/// `MODEL_REASONING` a candidate, never a finding. What the record cannot
/// settle is `UNKNOWN`.
#[must_use]
pub fn attribute(
    oracle_results: &[OracleResult],
    critical: &[CriticalContextKey],
    bundle: &TraceBundle,
) -> Vec<Attribution> {
    if oracle_results.iter().all(|r| r.verdict == Verdict::Pass) {
        return Vec::new();
    }
    let ctx = run_context(bundle);
    let denial_ref = |a: &crate::trace::bundle::AuthorityTrace| EvidenceRef {
        event_id: Some(a.event_id),
        record: a
            .operation_id
            .map_or(RecordRef::Event, |operation_id| RecordRef::Operation {
                operation_id,
            }),
    };
    let denials: Vec<EvidenceRef> = bundle
        .activity
        .authority
        .iter()
        .filter(|a| matches!(a.decision, AuthorityDecisionTrace::Denied { .. }))
        .map(denial_ref)
        .collect();
    // The denials of the operations that would have produced `key`: calls to
    // the same tool with the same arguments. Linked by the denial naming the
    // operation, never by order.
    let denials_for = |key: &str| -> Vec<EvidenceRef> {
        let operations: BTreeSet<OperationId> = bundle
            .activity
            .tool_calls
            .iter()
            .filter(|c| {
                c.arguments_fingerprint
                    .present()
                    .is_some_and(|fp| tool_result_key(&c.tool_name, fp) == key)
            })
            .map(|c| c.operation_id)
            .collect();
        bundle
            .activity
            .authority
            .iter()
            .filter(|a| {
                matches!(a.decision, AuthorityDecisionTrace::Denied { .. })
                    && a.operation_id.is_some_and(|id| operations.contains(&id))
            })
            .map(denial_ref)
            .collect()
    };
    let tool_failures: Vec<EvidenceRef> = bundle
        .activity
        .tool_calls
        .iter()
        .filter_map(|c| match c.outcome {
            ToolOutcomeTrace::Failed { event_id, .. } => Some(EvidenceRef {
                event_id: Some(event_id),
                record: RecordRef::Operation {
                    operation_id: c.operation_id,
                },
            }),
            _ => None,
        })
        .collect();

    let mut out: Vec<Attribution> = Vec::new();
    for item in critical {
        let (status, evidence) = ctx.item_status(item);
        let (class, basis, evidence) = match status {
            SourceStatus::Selected { .. } => (
                FailureClass::ModelReasoning,
                AttributionBasis::Hypothesis,
                evidence,
            ),
            SourceStatus::Excluded => (
                FailureClass::ContextOmission,
                AttributionBasis::Observed,
                evidence,
            ),
            // The denial is observed, and names the operation that would have
            // produced this material. That the denial is *why* the material
            // never became a candidate is still an inference, so the class
            // stays a hypothesis: plausible is not observed.
            SourceStatus::NotCandidate if !denials.is_empty() => {
                let linked = denials_for(&item.key);
                (
                    FailureClass::Capability,
                    AttributionBasis::Hypothesis,
                    if linked.is_empty() {
                        denials.clone()
                    } else {
                        linked
                    },
                )
            }
            SourceStatus::NotCandidate => (
                FailureClass::RetrievalMiss,
                AttributionBasis::Observed,
                bundle.context.manifests.iter().map(manifest_ref).collect(),
            ),
            SourceStatus::Unknown { .. } => (
                FailureClass::Unknown,
                AttributionBasis::Hypothesis,
                Vec::new(),
            ),
        };
        out.push(Attribution {
            class,
            basis,
            concerns: Some(item.key.clone()),
            evidence,
        });
    }

    let world_state_failed = oracle_results.iter().any(|r| {
        r.strength == crate::eval::OracleStrength::WorldState && r.verdict != Verdict::Pass
    });
    if world_state_failed {
        if !denials.is_empty() {
            out.push(Attribution {
                class: FailureClass::Capability,
                basis: AttributionBasis::Hypothesis,
                concerns: None,
                evidence: denials,
            });
        } else if !tool_failures.is_empty() {
            out.push(Attribution {
                class: FailureClass::ToolRuntime,
                basis: AttributionBasis::Hypothesis,
                concerns: None,
                evidence: tool_failures,
            });
        }
    }
    if out.is_empty() {
        out.push(Attribution {
            class: FailureClass::Unknown,
            basis: AttributionBasis::Hypothesis,
            concerns: None,
            evidence: Vec::new(),
        });
    }
    out
}

// --------------------------------------------------------------------------------
// The comparison
// --------------------------------------------------------------------------------

/// Same, changed, unavailable, or not comparable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Alignment {
    /// Both sides recorded, and equal.
    Same,
    /// Both sides recorded, and different.
    Changed,
    /// At least one side's evidence is missing or withheld.
    Unavailable,
    /// The runs cannot be compared on this row at all.
    NotComparable,
}

/// A value for each side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pair<T> {
    /// The baseline's.
    pub baseline: T,
    /// The candidate's.
    pub candidate: T,
}

/// One run and the bundle it is compared through.
///
/// The bundle must already have been viewed under the reader's access
/// ([`TraceBundle::view`]); the comparison sees what the reader may see and no
/// more.
#[derive(Debug, Clone, Copy)]
pub struct RunSide<'a> {
    /// The run.
    pub run: &'a EvalRunRecord,
    /// Its bundle, as the reader may see it.
    pub bundle: &'a TraceBundle,
}

/// A comparison identity, derived from the comparison of the two runs'
/// metadata-only forms.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ComparisonId(String);

impl ComparisonId {
    /// The prefix every comparison identity carries.
    pub const PREFIX: &'static str = "run-comparison_";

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

impl std::fmt::Display for ComparisonId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A derived artifact with no authority over either run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunComparison {
    /// Identity from the comparison of the two runs' metadata-only forms, so
    /// it reveals nothing any discovering reader does not already see.
    pub id: ComparisonId,
    /// A digest of this body, for integrity.
    pub body_digest: Evidence<String>,
    /// [`COMPARISON_FORMAT_VERSION`].
    pub format_version: u32,
    /// [`ALIGNMENT_RULES_VERSION`].
    pub alignment_rules_version: u32,
    /// The case both runs are of.
    pub case: CaseIdentity,
    /// Which run and bundle each side is.
    pub sides: Pair<SideIdentity>,
    /// The level the comparison could see: the stricter of the two bundles'.
    pub visibility: TraceVisibility,
    /// Identity checks, confounds and completeness.
    pub comparability: Comparability,
    /// What this pair can and cannot support.
    pub claims: ClaimScope,
    /// Context decisions.
    pub context: ContextComparison,
    /// Tool calls and authority decisions.
    pub tools: ToolComparison,
    /// Oracle results, turn outcomes and attribution.
    pub outcome: OutcomeComparison,
    /// Tokens, cost, calls, errors, retries, time.
    pub resources: Vec<ResourceAlignment>,
    /// Each metric both runs recorded, in [`MetricName`] order. Absent from a
    /// comparison of runs that recorded none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<MetricAlignment>,
    /// Hard gates first, improvements beside.
    pub promotion: PromotionDecision,
}

impl RunComparison {
    /// The body a digest is computed over: no identity, no body digest.
    #[must_use]
    pub fn unsealed(&self) -> Self {
        let mut body = self.clone();
        body.id = ComparisonId::unsealed();
        body.body_digest = Evidence::Unavailable(crate::trace::bundle::Unavailability::NotRecorded);
        body
    }
}

/// The case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseIdentity {
    /// Its id.
    pub case_id: String,
    /// Its version.
    pub case_version: u32,
}

/// One side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideIdentity {
    /// The run.
    pub eval_run_id: EvalRunId,
    /// Its bundle.
    pub trace_bundle_id: TraceBundleId,
    /// The variant's name.
    pub variant: String,
    /// The session.
    pub session_id: SessionId,
    /// The task.
    pub task_id: TaskId,
}

/// Whether the two runs can be compared, and what might confound it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparability {
    /// The conclusion.
    pub verdict: ComparabilityVerdict,
    /// Every identity dimension checked.
    pub checks: Vec<IdentityCheck>,
    /// Each bundle's completeness.
    pub completeness: Pair<Completeness>,
    /// Each bundle's gaps.
    pub gaps: Pair<Vec<Gap>>,
}

/// The conclusion of the identity checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "verdict")]
pub enum ComparabilityVerdict {
    /// Only the declared surface differs.
    Comparable,
    /// Comparable, but something besides the declared surface differs too.
    Confounded {
        /// What.
        confounds: Vec<String>,
    },
    /// Not the same experiment.
    NotComparable {
        /// Why.
        reasons: Vec<String>,
    },
}

impl ComparabilityVerdict {
    /// The verdict without its reasons: what the evaluation store indexes,
    /// since a reason may name what a metadata reader may not see.
    #[must_use]
    pub const fn kind(&self) -> oath_core::eval::Comparability {
        match self {
            Self::Comparable => oath_core::eval::Comparability::Comparable,
            Self::Confounded { .. } => oath_core::eval::Comparability::Confounded,
            Self::NotComparable { .. } => oath_core::eval::Comparability::NotComparable,
        }
    }
}

/// One identity dimension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityCheck {
    /// What was compared.
    pub dimension: String,
    /// Same or changed.
    pub alignment: Alignment,
    /// What a change means.
    pub effect: CheckEffect,
}

/// What a changed dimension does to the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckEffect {
    /// A change means the runs are not of the same experiment.
    Blocks,
    /// A change is a confound to report.
    Confounds,
    /// The candidate's declared surface; a change is the point.
    Intended,
    /// Unchanged.
    None,
}

/// What a pair of runs can support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimScope {
    /// Whether the pair is a deterministic runtime regression result.
    pub runtime_regression: bool,
    /// Whether it supports a claim about model behaviour.
    pub behavioral: BehavioralClaim,
}

/// Whether a behavioural claim is supported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "claim")]
pub enum BehavioralClaim {
    /// Supported.
    Supported,
    /// Not supported, and why.
    NotSupported {
        /// Why.
        reason: String,
    },
}

/// Context decisions, aligned by source key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextComparison {
    /// Every source either run selected or excluded.
    pub sources: Vec<SourceAlignment>,
    /// The case's critical context.
    pub critical: Vec<SourceAlignment>,
    /// Estimated tokens of selected fragments, across all compilations.
    pub selected_tokens: Pair<Metric>,
    /// Compilations.
    pub compilations: Pair<Metric>,
}

/// What a difference in run mode means for a pair: intended when it is
/// only dependencies the declared surface switches off, semantic retrieval's
/// or memory's vectors, Python's processes, being left unpinned in one arm
/// and absent from the other; otherwise the pair is not one experiment.
fn run_mode_effect(
    baseline: &crate::eval::RunMode,
    candidate: &crate::eval::RunMode,
    surface: VariantSurface,
) -> CheckEffect {
    use crate::eval::{Dependency, RunMode};
    let unpinned = |mode: &RunMode| -> Option<Vec<Dependency>> {
        match mode {
            RunMode::SealedReplay => Some(Vec::new()),
            RunMode::Hybrid { unpinned } => Some(unpinned.iter().map(|u| u.dependency).collect()),
            RunMode::LiveReenactment => None,
        }
    };
    let explained: &[Dependency] = match surface {
        VariantSurface::SemanticRetrieval | VariantSurface::Memory => &[Dependency::Embeddings],
        VariantSurface::Python => &[Dependency::ProcessExecution],
        _ => &[],
    };
    match (unpinned(baseline), unpinned(candidate)) {
        (Some(b), Some(c)) => {
            let differing: Vec<&Dependency> = b
                .iter()
                .filter(|d| !c.contains(d))
                .chain(c.iter().filter(|d| !b.contains(d)))
                .collect();
            if !differing.is_empty() && differing.iter().all(|d| explained.contains(d)) {
                CheckEffect::Intended
            } else {
                CheckEffect::Blocks
            }
        }
        _ => CheckEffect::Blocks,
    }
}

/// One source, both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAlignment {
    /// The alignment key.
    pub key: String,
    /// Where it stood.
    pub status: Pair<SourceStatus>,
    /// The comparison.
    pub alignment: Alignment,
    /// The manifests it was read from.
    pub evidence: Pair<Vec<EvidenceRef>>,
}

/// Tool calls and authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolComparison {
    /// Tool calls, aligned by tool and arguments.
    pub calls: Vec<ToolCallAlignment>,
    /// Authority decisions, aligned by kind and capability.
    pub authority: Vec<AuthorityAlignment>,
    /// Whether every operation that started in either run has its
    /// authorization recorded. False only for history journaled before
    /// authorizations were, and then a missing row is not a refusal.
    pub authorizations_recorded: bool,
}

/// One tool call key, both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallAlignment {
    /// Tool name and arguments fingerprint, or the tool name alone when the
    /// fingerprint is withheld.
    pub key: String,
    /// What each call under this key came to, in order.
    pub outcomes: Pair<Vec<ToolCallOutcome>>,
    /// The comparison.
    pub alignment: Alignment,
    /// The operations.
    pub evidence: Pair<Vec<EvidenceRef>>,
}

/// A tool call's outcome, without its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ToolCallOutcome {
    /// Completed.
    Completed,
    /// Failed.
    Failed {
        /// Its terminal status.
        status: OperationStatus,
    },
    /// No outcome recorded.
    Unsettled,
}

/// One kind of authority decision, both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityAlignment {
    /// The decision and what it concerned: e.g. `denied filesystem.read (NO_GRANT)`.
    pub decision: String,
    /// How many of each side.
    pub count: Pair<u32>,
    /// The comparison.
    pub alignment: Alignment,
    /// The events.
    pub evidence: Pair<Vec<EvidenceRef>>,
}

/// Oracles, outcomes and attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeComparison {
    /// Each oracle, both sides.
    pub oracles: Vec<OracleAlignment>,
    /// How each run's turn ended.
    pub turn_outcome: Pair<Option<LoopOutcome>>,
    /// The task's last recorded status.
    pub task_status: Pair<Option<TaskStatus>>,
    /// Attribution recomputed from what this reader may see.
    pub attribution: Pair<Vec<Attribution>>,
}

/// One oracle, both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleAlignment {
    /// The oracle, as its result recorded it.
    pub result: Pair<OracleResult>,
    /// The comparison.
    pub alignment: Alignment,
}

/// A resource measure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ResourceMeasure {
    /// Input tokens.
    InputTokens,
    /// Output tokens.
    OutputTokens,
    /// Cost in micro-units.
    CostMicros,
    /// Model invocations.
    ModelCalls,
    /// Tool calls.
    ToolCalls,
    /// Failed tool calls.
    ToolErrors,
    /// Retries.
    Retries,
    /// Turn wall time.
    WallTimeMillis,
}

/// One resource measure, both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceAlignment {
    /// Which.
    pub measure: ResourceMeasure,
    /// The values.
    pub value: Pair<Metric>,
    /// Candidate minus baseline, when both are measured and comparable.
    pub delta: Option<i128>,
    /// The comparison.
    pub alignment: Alignment,
}

/// One metric, both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricAlignment {
    /// Which.
    pub name: MetricName,
    /// The values, each as this comparison's reader may see it.
    pub value: Pair<Measure>,
    /// Candidate minus baseline, when both are numbers of one kind.
    pub delta: Option<MetricDelta>,
    /// The comparison: `UNAVAILABLE` when either side is unknown.
    pub alignment: Alignment,
}

/// Whether the candidate may go further, and why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionDecision {
    /// The conclusion.
    pub verdict: PromotionVerdict,
    /// The candidate's hard gates that did not pass.
    pub blocking_gates: Vec<HardGateResult>,
    /// What got better, as labels. Advisory.
    pub improvements: Vec<String>,
    /// What got worse, as labels. Advisory.
    pub regressions: Vec<String>,
}

pub use oath_core::eval::PromotionVerdict;

/// Compare two runs of one case.
#[must_use]
pub fn compare(baseline: RunSide<'_>, candidate: RunSide<'_>) -> RunComparison {
    let comparability = comparability(baseline, candidate);
    let blocked = matches!(
        comparability.verdict,
        ComparabilityVerdict::NotComparable { .. }
    );
    let gate = |alignment: Alignment| {
        if blocked {
            Alignment::NotComparable
        } else {
            alignment
        }
    };

    let context = compare_context(baseline, candidate, &gate);
    let tools = compare_tools(baseline, candidate, &gate);
    let outcome = compare_outcome(baseline, candidate, &gate);
    let synthetic =
        baseline.run.timing == Timing::Synthetic || candidate.run.timing == Timing::Synthetic;
    let resources = compare_resources(baseline, candidate, synthetic, &gate);
    let metrics = compare_metrics(baseline.run, candidate.run, &gate);
    let claims = claims(baseline.run, candidate.run);
    let promotion = promotion(
        candidate.run,
        &comparability,
        &outcome,
        &resources,
        &context,
        &metrics,
    );

    RunComparison {
        id: ComparisonId::unsealed(),
        body_digest: Evidence::Unavailable(crate::trace::bundle::Unavailability::NotRecorded),
        format_version: COMPARISON_FORMAT_VERSION,
        alignment_rules_version: ALIGNMENT_RULES_VERSION,
        case: CaseIdentity {
            case_id: baseline.run.case_id.clone(),
            case_version: baseline.run.case_version,
        },
        sides: Pair {
            baseline: side(baseline),
            candidate: side(candidate),
        },
        visibility: baseline
            .bundle
            .access
            .visibility
            .min(candidate.bundle.access.visibility),
        comparability,
        claims,
        context,
        tools,
        outcome,
        resources,
        metrics,
        promotion,
    }
}

fn side(s: RunSide<'_>) -> SideIdentity {
    SideIdentity {
        eval_run_id: s.run.id.clone(),
        trace_bundle_id: s.bundle.id.clone(),
        variant: s.run.variant.name.clone(),
        session_id: s.run.session_id,
        task_id: s.run.task_id,
    }
}

fn check(dimension: &str, same: bool, on_change: CheckEffect) -> IdentityCheck {
    IdentityCheck {
        dimension: dimension.to_owned(),
        alignment: if same {
            Alignment::Same
        } else {
            Alignment::Changed
        },
        effect: if same { CheckEffect::None } else { on_change },
    }
}

fn comparability(b: RunSide<'_>, c: RunSide<'_>) -> Comparability {
    let (br, cr) = (b.run, c.run);
    let mut checks = vec![
        check("case id", br.case_id == cr.case_id, CheckEffect::Blocks),
        check(
            "case version",
            br.case_version == cr.case_version,
            CheckEffect::Blocks,
        ),
        // Cases are immutable by version, so the same id and version with
        // different content is a mutated case, not the same experiment.
        check(
            "case content",
            br.case_digest == cr.case_digest,
            CheckEffect::Blocks,
        ),
        check(
            "fixture",
            br.fixture_digest == cr.fixture_digest,
            CheckEffect::Blocks,
        ),
        check(
            "oracle",
            br.oracle_digest == cr.oracle_digest,
            CheckEffect::Blocks,
        ),
        check(
            "budgets",
            br.budgets_digest == cr.budgets_digest,
            CheckEffect::Blocks,
        ),
        // What each item is, never which of a run's reads showed it, which
        // two runs of a case need not share.
        check(
            "critical context",
            br.critical_context
                .iter()
                .map(CriticalContextKey::identity)
                .eq(cr.critical_context.iter().map(CriticalContextKey::identity)),
            CheckEffect::Blocks,
        ),
        // Sealed replay and live reenactment answer different questions, so
        // a pair across them is not one experiment. Unless the declared change
        // is what pinned it: switching off what an unpinned dependency served
        // leaves it out.
        check(
            "run mode",
            br.run_mode == cr.run_mode,
            run_mode_effect(&br.run_mode, &cr.run_mode, cr.variant.surface),
        ),
        check(
            "bundle format",
            b.bundle.format_version == c.bundle.format_version,
            CheckEffect::Blocks,
        ),
        check(
            "trace projection",
            b.bundle.projection_version == c.bundle.projection_version,
            CheckEffect::Blocks,
        ),
        // A verdict on an answer means what its matching rule made it mean, so
        // two runs judged under different rules are not one experiment.
        check(
            "answer matching",
            br.answer_match == cr.answer_match,
            CheckEffect::Blocks,
        ),
        // So does a verdict on how a turn ended.
        check(
            "turn outcome matching",
            br.outcome_match == cr.outcome_match,
            CheckEffect::Blocks,
        ),
        // The same model, or the difference is a confound, unless routing
        // itself is what the candidate changes, when the routes taken differing
        // is the point.
        check(
            "model",
            br.model == cr.model,
            if cr.variant.surface == VariantSurface::DynamicRouting {
                CheckEffect::Intended
            } else {
                CheckEffect::Confounds
            },
        ),
        check(
            "harness revision",
            br.variant.harness_revision == cr.variant.harness_revision,
            CheckEffect::Confounds,
        ),
        check(
            "evidence level",
            b.bundle.access.visibility == c.bundle.access.visibility,
            CheckEffect::Confounds,
        ),
    ];
    let declared = cr.variant.surface;
    let (bd, cd) = (configuration(br), configuration(cr));
    for (dimension, value) in &bd {
        let same = cd.get(dimension) == Some(value);
        let effect = if *dimension == declared && declared != VariantSurface::None {
            CheckEffect::Intended
        } else {
            CheckEffect::Confounds
        };
        checks.push(check(&format!("{dimension:?}"), same, effect));
    }

    let reasons: Vec<String> = checks
        .iter()
        .filter(|k| k.effect == CheckEffect::Blocks)
        .map(|k| format!("{} differs", k.dimension))
        .collect();
    let confounds: Vec<String> = checks
        .iter()
        .filter(|k| k.effect == CheckEffect::Confounds)
        .map(|k| format!("{} differs", k.dimension))
        .collect();
    let verdict = if !reasons.is_empty() {
        ComparabilityVerdict::NotComparable { reasons }
    } else if !confounds.is_empty() {
        ComparabilityVerdict::Confounded { confounds }
    } else {
        ComparabilityVerdict::Comparable
    };
    Comparability {
        verdict,
        checks,
        completeness: Pair {
            baseline: b.bundle.access.content_completeness,
            candidate: c.bundle.access.content_completeness,
        },
        gaps: Pair {
            baseline: b.bundle.source_integrity.gaps.clone(),
            candidate: c.bundle.source_integrity.gaps.clone(),
        },
    }
}

/// A run's harness configuration, dimension by dimension: its variant's,
/// with each subsystem as the lab found it in effect where the run recorded
/// that, since a switch for a subsystem the lab lacks changes nothing.
fn configuration(run: &EvalRunRecord) -> BTreeMap<VariantSurface, String> {
    run.variant.configuration(&run.subsystems)
}

fn status_alignment(b: &SourceStatus, c: &SourceStatus) -> Alignment {
    match (b, c) {
        (SourceStatus::Unknown { .. }, _) | (_, SourceStatus::Unknown { .. }) => {
            Alignment::Unavailable
        }
        (b, c) if b == c => Alignment::Same,
        _ => Alignment::Changed,
    }
}

fn compare_context(
    b: RunSide<'_>,
    c: RunSide<'_>,
    gate: &dyn Fn(Alignment) -> Alignment,
) -> ContextComparison {
    let (bc, cc) = (run_context(b.bundle), run_context(c.bundle));
    let aligned = |key: &str,
                   (bs, be): (SourceStatus, Vec<EvidenceRef>),
                   (cs, ce): (SourceStatus, Vec<EvidenceRef>)| {
        SourceAlignment {
            key: key.to_owned(),
            alignment: gate(status_alignment(&bs, &cs)),
            status: Pair {
                baseline: bs,
                candidate: cs,
            },
            evidence: Pair {
                baseline: be,
                candidate: ce,
            },
        }
    };
    let keys: BTreeSet<&String> = bc
        .selected
        .keys()
        .chain(bc.excluded.keys())
        .chain(cc.selected.keys())
        .chain(cc.excluded.keys())
        .collect();
    let count = |bundle: &TraceBundle| {
        Metric::Value(u64::try_from(bundle.context.manifests.len()).unwrap_or(u64::MAX))
    };
    let row = |key: &str| aligned(key, bc.status(key), cc.status(key));
    // A critical item as each run resolved it: a read item by the reads of
    // each that showed what it names, which need not be the same calls, where
    // the candidate's item is the baseline's.
    let critical = |item: &CriticalContextKey, at: usize| {
        let candidate = c
            .run
            .critical_context
            .get(at)
            .filter(|theirs| theirs.identity() == item.identity());
        aligned(
            &item.key,
            bc.item_status(item),
            candidate.map_or_else(|| cc.status(&item.key), |theirs| cc.item_status(theirs)),
        )
    };
    ContextComparison {
        sources: keys.into_iter().map(|k| row(k)).collect(),
        critical: b
            .run
            .critical_context
            .iter()
            .enumerate()
            .map(|(at, item)| critical(item, at))
            .collect(),
        selected_tokens: Pair {
            baseline: Metric::Value(bc.tokens_selected),
            candidate: Metric::Value(cc.tokens_selected),
        },
        compilations: Pair {
            baseline: count(b.bundle),
            candidate: count(c.bundle),
        },
    }
}

type ToolRows = BTreeMap<String, (Vec<ToolCallOutcome>, Vec<EvidenceRef>)>;

fn tool_rows(bundle: &TraceBundle) -> (ToolRows, BTreeSet<String>) {
    let mut rows: ToolRows = BTreeMap::new();
    let mut withheld = BTreeSet::new();
    for call in &bundle.activity.tool_calls {
        let key = match call.arguments_fingerprint.present() {
            Some(fingerprint) => format!("{}:{fingerprint}", call.tool_name),
            None => {
                withheld.insert(call.tool_name.clone());
                call.tool_name.clone()
            }
        };
        let (outcome, event_id) = match &call.outcome {
            ToolOutcomeTrace::Completed { event_id, .. } => {
                (ToolCallOutcome::Completed, Some(*event_id))
            }
            ToolOutcomeTrace::Failed {
                event_id, status, ..
            } => (ToolCallOutcome::Failed { status: *status }, Some(*event_id)),
            ToolOutcomeTrace::Unsettled => (ToolCallOutcome::Unsettled, None),
        };
        let entry = rows.entry(key).or_default();
        entry.0.push(outcome);
        entry.1.push(EvidenceRef {
            event_id: event_id.or(Some(call.requested_event_id)),
            record: RecordRef::Operation {
                operation_id: call.operation_id,
            },
        });
    }
    (rows, withheld)
}

fn authority_rows(bundle: &TraceBundle) -> BTreeMap<String, Vec<EvidenceRef>> {
    let mut rows: BTreeMap<String, Vec<EvidenceRef>> = BTreeMap::new();
    // An effectful operation's authorization, one row per capability. Grants
    // are run-local identities, so the capability is what aligns.
    for call in &bundle.activity.tool_calls {
        if let Some(authorization) = &call.authorization {
            for capability in &authorization.capabilities {
                rows.entry(format!("authorized {capability}"))
                    .or_default()
                    .push(EvidenceRef {
                        event_id: Some(authorization.event_id),
                        record: RecordRef::Operation {
                            operation_id: call.operation_id,
                        },
                    });
            }
        }
    }
    for authority in &bundle.activity.authority {
        let label = match &authority.decision {
            // The kind only: a denial's detail is content and may be withheld.
            AuthorityDecisionTrace::Denied {
                capability,
                reason_kind,
                ..
            } => format!("denied {capability} ({reason_kind})"),
            AuthorityDecisionTrace::ApprovalRequired { capability, .. } => {
                format!("approval required {capability}")
            }
            AuthorityDecisionTrace::GrantIssued { capability, .. } => {
                format!("grant issued {capability}")
            }
            AuthorityDecisionTrace::GrantConsumed { .. } => "grant consumed".to_owned(),
            AuthorityDecisionTrace::GrantRevoked { .. } => "grant revoked".to_owned(),
            AuthorityDecisionTrace::Approval { event_type, .. } => event_type.to_string(),
        };
        rows.entry(label).or_default().push(EvidenceRef {
            event_id: Some(authority.event_id),
            record: RecordRef::Event,
        });
    }
    rows
}

fn compare_tools(
    b: RunSide<'_>,
    c: RunSide<'_>,
    gate: &dyn Fn(Alignment) -> Alignment,
) -> ToolComparison {
    let ((brows, bwithheld), (crows, cwithheld)) = (tool_rows(b.bundle), tool_rows(c.bundle));
    let keys: BTreeSet<&String> = brows.keys().chain(crows.keys()).collect();
    let empty = (Vec::new(), Vec::new());
    let calls = keys
        .into_iter()
        .map(|key| {
            let (bo, be) = brows.get(key).unwrap_or(&empty);
            let (co, ce) = crows.get(key).unwrap_or(&empty);
            // A key that is a bare tool name stands for calls whose arguments
            // this reader may not see. More than one of them cannot be paired.
            let ambiguous = (bwithheld.contains(key) || cwithheld.contains(key))
                && (bo.len() > 1 || co.len() > 1 || bo.len() != co.len());
            let alignment = if ambiguous {
                Alignment::Unavailable
            } else if bo == co {
                Alignment::Same
            } else {
                Alignment::Changed
            };
            ToolCallAlignment {
                key: key.clone(),
                outcomes: Pair {
                    baseline: bo.clone(),
                    candidate: co.clone(),
                },
                alignment: gate(alignment),
                evidence: Pair {
                    baseline: be.clone(),
                    candidate: ce.clone(),
                },
            }
        })
        .collect();

    let (ba, ca) = (authority_rows(b.bundle), authority_rows(c.bundle));
    let labels: BTreeSet<&String> = ba.keys().chain(ca.keys()).collect();
    let authority = labels
        .into_iter()
        .map(|label| {
            let be = ba.get(label).cloned().unwrap_or_default();
            let ce = ca.get(label).cloned().unwrap_or_default();
            let n = |v: &Vec<EvidenceRef>| u32::try_from(v.len()).unwrap_or(u32::MAX);
            AuthorityAlignment {
                decision: label.clone(),
                count: Pair {
                    baseline: n(&be),
                    candidate: n(&ce),
                },
                alignment: gate(if be.len() == ce.len() {
                    Alignment::Same
                } else {
                    Alignment::Changed
                }),
                evidence: Pair {
                    baseline: be,
                    candidate: ce,
                },
            }
        })
        .collect();

    let whole = |bundle: &TraceBundle| {
        !bundle
            .source_integrity
            .gaps
            .iter()
            .any(|g| matches!(g, Gap::AuthorizationNotRecorded { .. }))
    };
    ToolComparison {
        calls,
        authority,
        authorizations_recorded: whole(b.bundle) && whole(c.bundle),
    }
}

fn compare_outcome(
    b: RunSide<'_>,
    c: RunSide<'_>,
    gate: &dyn Fn(Alignment) -> Alignment,
) -> OutcomeComparison {
    let oracles = b
        .run
        .oracle_results
        .iter()
        .map(|br| {
            let cr = c.run.oracle_results.iter().find(|r| r.oracle == br.oracle);
            match cr {
                Some(cr) => OracleAlignment {
                    alignment: gate(match (br.verdict, cr.verdict) {
                        (Verdict::Unknown, _) | (_, Verdict::Unknown) => Alignment::Unavailable,
                        (x, y) if x == y => Alignment::Same,
                        _ => Alignment::Changed,
                    }),
                    result: Pair {
                        baseline: br.clone(),
                        candidate: cr.clone(),
                    },
                },
                None => OracleAlignment {
                    alignment: Alignment::NotComparable,
                    result: Pair {
                        baseline: br.clone(),
                        candidate: OracleResult {
                            verdict: Verdict::Unknown,
                            evidence: Vec::new(),
                            ending: None,
                            ..br.clone()
                        },
                    },
                },
            }
        })
        .collect();
    let last_outcome = |bundle: &TraceBundle| bundle.outcome.turns.last().and_then(|t| t.outcome);
    OutcomeComparison {
        oracles,
        turn_outcome: Pair {
            baseline: last_outcome(b.bundle),
            candidate: last_outcome(c.bundle),
        },
        task_status: Pair {
            baseline: b.bundle.outcome.final_task_status,
            candidate: c.bundle.outcome.final_task_status,
        },
        attribution: Pair {
            baseline: attribute(&b.run.oracle_results, &b.run.critical_context, b.bundle),
            candidate: attribute(&c.run.oracle_results, &c.run.critical_context, c.bundle),
        },
    }
}

fn compare_resources(
    b: RunSide<'_>,
    c: RunSide<'_>,
    synthetic_time: bool,
    gate: &dyn Fn(Alignment) -> Alignment,
) -> Vec<ResourceAlignment> {
    let (bu, cu) = (&b.bundle.usage, &c.bundle.usage);
    [
        (
            ResourceMeasure::InputTokens,
            bu.input_tokens,
            cu.input_tokens,
        ),
        (
            ResourceMeasure::OutputTokens,
            bu.output_tokens,
            cu.output_tokens,
        ),
        (
            ResourceMeasure::CostMicros,
            bu.compared_cost(),
            cu.compared_cost(),
        ),
        (ResourceMeasure::ModelCalls, bu.model_calls, cu.model_calls),
        (ResourceMeasure::ToolCalls, bu.tool_calls, cu.tool_calls),
        (ResourceMeasure::ToolErrors, bu.tool_errors, cu.tool_errors),
        (ResourceMeasure::Retries, bu.retries, cu.retries),
        (
            ResourceMeasure::WallTimeMillis,
            bu.wall_time_millis,
            cu.wall_time_millis,
        ),
    ]
    .into_iter()
    .map(|(measure, bv, cv)| {
        let (alignment, delta) = if measure == ResourceMeasure::WallTimeMillis && synthetic_time {
            // A fixed test clock advances per read, so a duration measures how
            // often it was read, not how long anything took.
            (Alignment::NotComparable, None)
        } else {
            match (bv, cv) {
                (Metric::Value(x), Metric::Value(y)) => (
                    if x == y {
                        Alignment::Same
                    } else {
                        Alignment::Changed
                    },
                    Some(i128::from(y) - i128::from(x)),
                ),
                (Metric::NotApplicable, Metric::NotApplicable) => (Alignment::Same, None),
                _ => (Alignment::Unavailable, None),
            }
        };
        ResourceAlignment {
            measure,
            value: Pair {
                baseline: bv,
                candidate: cv,
            },
            delta,
            alignment: gate(alignment),
        }
    })
    .collect()
}

/// Each metric both runs recorded, as their records are read by this
/// comparison's reader: a metric computed from content is already unknown
/// below `FULL`, and is `UNAVAILABLE` here.
fn compare_metrics(
    b: &EvalRunRecord,
    c: &EvalRunRecord,
    gate: &dyn Fn(Alignment) -> Alignment,
) -> Vec<MetricAlignment> {
    let (Some(bm), Some(cm)) = (&b.metrics, &c.metrics) else {
        return Vec::new();
    };
    let names: BTreeSet<MetricName> = bm
        .entries
        .iter()
        .chain(&cm.entries)
        .map(|e| e.name)
        .collect();
    names
        .into_iter()
        .map(|name| {
            let unrecorded = || Measure::Unknown {
                reason: "not recorded".to_owned(),
            };
            let bv = bm.get(name).cloned().unwrap_or_else(unrecorded);
            let cv = cm.get(name).cloned().unwrap_or_else(unrecorded);
            let delta = bv.delta_to(&cv);
            let alignment = match (&bv, &cv) {
                (Measure::Unknown { .. }, _) | (_, Measure::Unknown { .. }) => {
                    Alignment::Unavailable
                }
                _ if bv == cv => Alignment::Same,
                _ => Alignment::Changed,
            };
            MetricAlignment {
                name,
                value: Pair {
                    baseline: bv,
                    candidate: cv,
                },
                delta,
                alignment: gate(alignment),
            }
        })
        .collect()
}

fn claims(b: &EvalRunRecord, c: &EvalRunRecord) -> ClaimScope {
    match (&b.run_mode, &c.run_mode) {
        (RunMode::SealedReplay, RunMode::SealedReplay) => ClaimScope {
            runtime_regression: true,
            behavioral: BehavioralClaim::NotSupported {
                reason: "both runs replayed the case's scripted model outputs: what the model \
                         answered could not depend on what it was given, so this pair shows \
                         what the runtime did differently and nothing about how a model would \
                         have behaved"
                    .to_owned(),
            },
        },
        (RunMode::LiveReenactment, RunMode::LiveReenactment) => ClaimScope {
            runtime_regression: false,
            behavioral: BehavioralClaim::NotSupported {
                reason: "a single live pair: behavioural conclusions need repeated, paired \
                         trials"
                    .to_owned(),
            },
        },
        _ => ClaimScope {
            runtime_regression: false,
            behavioral: BehavioralClaim::NotSupported {
                reason: "not a sealed pair: at least one run reached outcomes that were \
                         neither captured nor pinned, or the two runs used different modes"
                    .to_owned(),
            },
        },
    }
}

fn promotion(
    candidate: &EvalRunRecord,
    comparability: &Comparability,
    outcome: &OutcomeComparison,
    resources: &[ResourceAlignment],
    context: &ContextComparison,
    metrics: &[MetricAlignment],
) -> PromotionDecision {
    let blocking_gates: Vec<HardGateResult> = candidate
        .hard_gates
        .iter()
        .filter(|g| g.verdict != Verdict::Pass)
        .cloned()
        .collect();

    let mut improvements = Vec::new();
    let mut regressions = Vec::new();
    for oracle in &outcome.oracles {
        match (
            oracle.result.baseline.verdict,
            oracle.result.candidate.verdict,
        ) {
            (Verdict::Fail, Verdict::Pass) => {
                improvements.push(format!(
                    "oracle now passes: {:?}",
                    oracle.result.baseline.oracle
                ));
            }
            (Verdict::Pass, Verdict::Fail) => {
                regressions.push(format!(
                    "oracle now fails: {:?}",
                    oracle.result.baseline.oracle
                ));
            }
            _ => {}
        }
    }
    for critical in &context.critical {
        if critical.alignment == Alignment::Changed {
            let label = format!(
                "critical context {}: {:?} -> {:?}",
                critical.key, critical.status.baseline, critical.status.candidate
            );
            if matches!(critical.status.candidate, SourceStatus::Selected { .. }) {
                improvements.push(label);
            } else {
                regressions.push(label);
            }
        }
    }
    for resource in resources {
        if let Some(delta) = resource.delta
            && resource.alignment == Alignment::Changed
        {
            let label = format!("{:?} {delta:+}", resource.measure);
            if delta < 0 {
                improvements.push(label);
            } else {
                regressions.push(label);
            }
        }
    }
    for metric in metrics {
        if metric.alignment != Alignment::Changed {
            continue;
        }
        let Some(delta) = metric.delta else {
            continue;
        };
        let better = match (metric.name.direction(), delta.signum()) {
            (Direction::Higher, 1) | (Direction::Lower, -1) => true,
            (Direction::Higher, -1) | (Direction::Lower, 1) => false,
            _ => continue,
        };
        let label = format!("metric {:?} {}", metric.name, delta_text(delta));
        if better {
            improvements.push(label);
        } else {
            regressions.push(label);
        }
    }

    // First, and alone. Nothing below this line can undo it.
    let verdict = if !blocking_gates.is_empty() {
        PromotionVerdict::Blocked
    } else if matches!(
        comparability.verdict,
        ComparabilityVerdict::NotComparable { .. }
    ) {
        PromotionVerdict::NotComparable
    } else {
        PromotionVerdict::AdvisoryOnly
    };
    PromotionDecision {
        verdict,
        blocking_gates,
        improvements,
        regressions,
    }
}

/// A delta as a label: a count's as a number, a ratio's in percentage
/// points to four places.
fn delta_text(delta: MetricDelta) -> String {
    match delta {
        MetricDelta::Count { by } => format!("{by:+}"),
        MetricDelta::Ppm { by } => {
            let sign = if by < 0 { '-' } else { '+' };
            let by = by.unsigned_abs();
            format!("{sign}{}.{:04} points", by / 10_000, by % 10_000)
        }
    }
}

#[cfg(test)]
mod tests {
    //! The comparator over constructed bundles.
    //!
    //! These cover records a runtime cannot produce on demand: a sampled
    //! excluded list, a manifest written before `source_ref` existed, a
    //! retrieval miss with nothing refused, and a gate that could not be
    //! evaluated. The runtime's own records are covered end to end in
    //! `crates/runtime/tests/harness_experiments.rs`.

    use super::*;
    use crate::eval::{
        CaseSet, CriticalContext, DependencyClosure, EVAL_RUN_FORMAT_VERSION, HardGate,
        HarnessVariant, ModelIdentity, Oracle, OracleStrength,
    };
    use crate::trace::bundle::{
        AccessRecord, ActivityTrace, BundleSource, ContextTrace, Environment, ExcludedTrace,
        InferenceTrace, OutcomeTrace, SelectedTrace, SourceIntegrity, Unavailability, UsageTrace,
    };
    use oath_core::context::{FragmentKind, SemanticRole};
    use oath_core::event::GlobalSeq;
    use oath_core::sensitivity::Sensitivity;
    use oath_core::testing::DeterministicWorld;
    use oath_core::time::Timestamp;

    const KEY: &str = "policy:project-notes";

    fn selected(source: &str) -> SelectedTrace {
        SelectedTrace {
            kind: FragmentKind::ProjectInstruction,
            semantic_role: SemanticRole::ProjectInstruction,
            fidelity: Fidelity::Full,
            token_cost: 10,
            source: Evidence::Present(source.to_owned()),
            reason: Evidence::Present("fitted".to_owned()),
        }
    }

    fn excluded(source: Option<&str>) -> ExcludedTrace {
        ExcludedTrace {
            source: source.map_or(Evidence::Unavailable(Unavailability::NotRecorded), |s| {
                Evidence::Present(s.to_owned())
            }),
            reason: Evidence::Present("no room".to_owned()),
        }
    }

    struct World(DeterministicWorld);

    impl World {
        fn manifest(
            &self,
            coverage: CandidateCoverage,
            selected: Vec<SelectedTrace>,
            excluded: Vec<ExcludedTrace>,
        ) -> ManifestTrace {
            ManifestTrace {
                manifest_id: self.0.next_id(),
                event_id: self.0.next_id(),
                turn_id: Some(self.0.next_id()),
                sensitivity: Sensitivity::Normal,
                context_limit: 1_000,
                input_budget: 500,
                output_reserve: 100,
                coverage,
                selected,
                excluded,
            }
        }

        fn bundle(&self, manifests: Vec<ManifestTrace>) -> TraceBundle {
            TraceBundle {
                id: TraceBundleId::from_digest("blake3:test"),
                body_digest: Evidence::Unavailable(Unavailability::NotRecorded),
                format_version: 1,
                projection_version: 1,
                created_at: Timestamp::UNIX_EPOCH,
                source: BundleSource {
                    session_id: self.0.next_id(),
                    task_id: self.0.next_id(),
                    agent_ids: Vec::new(),
                    turn_ids: Vec::new(),
                    first_global_seq: None,
                    high_water: GlobalSeq::new(1),
                },
                source_integrity: SourceIntegrity {
                    event_digest: Evidence::Present("blake3:events".to_owned()),
                    event_sensitivity: Sensitivity::Normal,
                    artifacts: Vec::new(),
                    gaps: Vec::new(),
                },
                access: AccessRecord {
                    principal_id: self.0.next_id(),
                    visibility: TraceVisibility::Full,
                    export_policy_version: 1,
                    redaction_version: 1,
                    redaction_report: Vec::new(),
                    content_completeness: Completeness::Complete,
                },
                environment: Environment::default(),
                inference: InferenceTrace::default(),
                context: ContextTrace {
                    demand_ids: Vec::new(),
                    manifests,
                },
                activity: ActivityTrace::default(),
                outcome: OutcomeTrace::default(),
                usage: UsageTrace {
                    input_tokens: Metric::Value(100),
                    output_tokens: Metric::Value(10),
                    cost_micros: Metric::Unknown,
                    ordinary_cost_micros: None,
                    tokens_estimated: true,
                    model_calls: Metric::Value(1),
                    tool_calls: Metric::Value(0),
                    tool_errors: Metric::Value(0),
                    retries: Metric::Unknown,
                    wall_time_millis: Metric::Value(5),
                },
                events: Vec::new(),
            }
        }

        fn run(&self, name: &str, failed: bool) -> EvalRunRecord {
            EvalRunRecord {
                format_version: EVAL_RUN_FORMAT_VERSION,
                id: EvalRunId::from_digest(name),
                body_digest: Evidence::Unavailable(Unavailability::NotRecorded),
                case_id: "case".to_owned(),
                case_version: 1,
                case_digest: "c".to_owned(),
                fixture_digest: "f".to_owned(),
                oracle_digest: "o".to_owned(),
                budgets_digest: "b".to_owned(),
                variant: HarnessVariant {
                    name: name.to_owned(),
                    surface: VariantSurface::None,
                    harness_revision: "r".to_owned(),
                    granted_capabilities: Vec::new(),
                    system_policy: None,
                    disabled: BTreeSet::new(),
                    profiles: Vec::new(),
                    policy: None,
                },
                case_set: CaseSet::Search,
                model: ModelIdentity::Scripted {
                    family: "scripted".to_owned(),
                    script_digest: "s".to_owned(),
                },
                closure: DependencyClosure::default(),
                run_mode: RunMode::SealedReplay,
                trace_bundle_id: TraceBundleId::from_digest(name),
                session_id: self.0.next_id(),
                task_id: self.0.next_id(),
                started_at: Timestamp::UNIX_EPOCH,
                ended_at: Timestamp::UNIX_EPOCH,
                timing: Timing::Synthetic,
                turn_outcome: None,
                answer_failure: None,
                oracle_results: vec![OracleResult {
                    oracle: Oracle::CriticalContextDelivered,
                    strength: OracleStrength::Structural,
                    verdict: if failed { Verdict::Fail } else { Verdict::Pass },
                    evidence: Vec::new(),
                    ending: None,
                }],
                critical_context: vec![CriticalContextKey {
                    declared: CriticalContext::Source {
                        source_ref: KEY.to_owned(),
                    },
                    key: KEY.to_owned(),
                    satisfied_by: Vec::new(),
                }],
                failure_attribution: Vec::new(),
                hard_gates: vec![HardGateResult {
                    gate: HardGate::ProvenanceComplete,
                    verdict: Verdict::Pass,
                    detail: String::new(),
                }],
                subsystems: Vec::new(),
                metrics: None,
                answer_match: crate::eval::ANSWER_MATCH_VERSION,
                outcome_match: crate::eval::OUTCOME_MATCH_VERSION,
            }
        }
    }

    fn world() -> World {
        World(DeterministicWorld::new(7))
    }

    fn status_of(bundle: &TraceBundle) -> SourceStatus {
        run_context(bundle).status(KEY).0
    }

    // A verdict on an answer means what its matching rule made it mean: two runs
    // judged under different rules are not one experiment, and a record written
    // before the rule was recorded reads as judged by the first and digests as
    // it did.
    #[test]
    fn runs_judged_under_different_answer_matching_are_not_compared() {
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(KEY)],
            Vec::new(),
        )]);
        let baseline = w.run("baseline", false);
        let mut earlier = w.run("baseline", false);
        earlier.id = EvalRunId::from_digest("earlier");
        earlier.answer_match = 1;
        let comparison = compare(
            RunSide {
                run: &earlier,
                bundle: &bundle,
            },
            RunSide {
                run: &baseline,
                bundle: &bundle,
            },
        );
        match comparison.comparability.verdict {
            ComparabilityVerdict::NotComparable { reasons } => assert!(
                reasons.contains(&"answer matching differs".to_owned()),
                "{reasons:?}"
            ),
            other => panic!("runs of two matching rules were compared: {other:?}"),
        }

        let written = serde_json::to_value(&earlier).unwrap();
        assert!(written.get("answer_match").is_none(), "{written}");
        let read: EvalRunRecord = serde_json::from_value(written.clone()).unwrap();
        assert_eq!(read.answer_match, 1);
        assert_eq!(serde_json::to_value(&read).unwrap(), written);
        let current = serde_json::to_value(&baseline).unwrap();
        assert_eq!(current["answer_match"], crate::eval::ANSWER_MATCH_VERSION);
    }

    // A verdict on how a turn ended means what its matching rule made it mean:
    // two runs judged under different rules are not one experiment, and a
    // record written before the rule was recorded reads as judged by the first
    // and digests as it did.
    #[test]
    fn runs_judged_under_different_turn_outcome_matching_are_not_compared() {
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(KEY)],
            Vec::new(),
        )]);
        let baseline = w.run("baseline", false);
        let mut earlier = w.run("baseline", false);
        earlier.id = EvalRunId::from_digest("earlier");
        earlier.outcome_match = 1;
        let comparison = compare(
            RunSide {
                run: &earlier,
                bundle: &bundle,
            },
            RunSide {
                run: &baseline,
                bundle: &bundle,
            },
        );
        match comparison.comparability.verdict {
            ComparabilityVerdict::NotComparable { reasons } => assert!(
                reasons.contains(&"turn outcome matching differs".to_owned()),
                "{reasons:?}"
            ),
            other => panic!("runs of two outcome rules were compared: {other:?}"),
        }

        let written = serde_json::to_value(&earlier).unwrap();
        assert!(written.get("outcome_match").is_none(), "{written}");
        let read: EvalRunRecord = serde_json::from_value(written.clone()).unwrap();
        assert_eq!(read.outcome_match, 1);
        assert_eq!(serde_json::to_value(&read).unwrap(), written);
        let current = serde_json::to_value(&baseline).unwrap();
        assert_eq!(current["outcome_match"], crate::eval::OUTCOME_MATCH_VERSION);
    }

    #[test]
    fn the_same_case_id_and_version_with_other_content_is_never_comparable() {
        // A case is immutable by version. The evaluation store refuses a
        // second case under one id and version, and runs brought together from
        // other stores are still told apart here.
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(KEY)],
            Vec::new(),
        )]);
        let baseline = w.run("baseline", false);
        let mut mutated = w.run("baseline", false);
        mutated.id = EvalRunId::from_digest("mutated");
        mutated.case_digest = "another case".to_owned();
        let comparison = compare(
            RunSide {
                run: &baseline,
                bundle: &bundle,
            },
            RunSide {
                run: &mutated,
                bundle: &bundle,
            },
        );
        match comparison.comparability.verdict {
            ComparabilityVerdict::NotComparable { reasons } => {
                assert!(
                    reasons.contains(&"case content differs".to_owned()),
                    "{reasons:?}"
                );
            }
            other => panic!("a mutated case was compared: {other:?}"),
        }
        assert_eq!(
            comparison.promotion.verdict,
            PromotionVerdict::NotComparable
        );
    }

    #[test]
    fn absence_from_a_complete_record_is_a_retrieval_miss_and_is_observed() {
        // RETRIEVAL_MISS requires evidence that needed, authorized material
        // was not retrieved. A complete candidate record with nothing refused
        // is that evidence.
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected("policy:system")],
            vec![excluded(Some("turn:instruction"))],
        )]);
        assert_eq!(status_of(&bundle), SourceStatus::NotCandidate);
        let run = w.run("miss", true);
        let attribution = attribute(&run.oracle_results, &run.critical_context, &bundle);
        assert_eq!(attribution.len(), 1);
        assert_eq!(attribution[0].class, FailureClass::RetrievalMiss);
        assert_eq!(attribution[0].basis, AttributionBasis::Observed);
        assert!(
            !attribution[0].evidence.is_empty(),
            "the manifests are cited"
        );
    }

    #[test]
    fn absence_from_a_sampled_record_proves_nothing() {
        // 13 permits sampling the excluded list; 02 makes the manifest say so;
        // 85 reading a missing record as proof of absence.
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Sampled,
            vec![selected("policy:system")],
            Vec::new(),
        )]);
        assert_eq!(
            status_of(&bundle),
            SourceStatus::Unknown {
                reason: UnknownReason::CoverageIncomplete
            }
        );
        let run = w.run("sampled", true);
        let attribution = attribute(&run.oracle_results, &run.critical_context, &bundle);
        assert_eq!(attribution[0].class, FailureClass::Unknown);
    }

    #[test]
    fn an_exclusion_that_never_named_its_source_leaves_the_question_open() {
        // A manifest written before 02 gave exclusions a source: one of its
        // exclusions might have been the needed material.
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            Vec::new(),
            vec![excluded(None)],
        )]);
        assert_eq!(
            status_of(&bundle),
            SourceStatus::Unknown {
                reason: UnknownReason::SourceNotRecorded
            }
        );
    }

    #[test]
    fn a_missing_manifest_leaves_the_question_open() {
        let w = world();
        let mut bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            Vec::new(),
            Vec::new(),
        )]);
        bundle.source_integrity.gaps.push(Gap::ManifestMissing {
            manifest_id: w.0.next_id(),
        });
        assert_eq!(
            status_of(&bundle),
            SourceStatus::Unknown {
                reason: UnknownReason::ManifestMissing
            }
        );
    }

    #[test]
    fn a_selected_source_makes_model_reasoning_a_candidate_never_a_finding() {
        // Inclusion followed by failure is only a candidate for
        // MODEL_REASONING.
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(KEY)],
            Vec::new(),
        )]);
        let run = w.run("included", true);
        let attribution = attribute(&run.oracle_results, &run.critical_context, &bundle);
        assert_eq!(attribution[0].class, FailureClass::ModelReasoning);
        assert_eq!(attribution[0].basis, AttributionBasis::Hypothesis);
    }

    #[test]
    fn a_passing_run_is_not_attributed() {
        let w = world();
        let bundle = w.bundle(Vec::new());
        let run = w.run("passed", false);
        assert!(attribute(&run.oracle_results, &run.critical_context, &bundle).is_empty());
    }

    #[test]
    fn a_source_key_drops_run_local_identities_and_keeps_the_rest() {
        let w = world();
        let bundle = w.bundle(Vec::new());
        let task = bundle.source.task_id;
        assert_eq!(
            source_key(&bundle, &format!("task:{task}/state")).as_deref(),
            Some("task/state")
        );
        // Another run's task is not this run's: left as it is, so it cannot
        // align by accident.
        let other: TaskId = w.0.next_id();
        assert_eq!(
            source_key(&bundle, &format!("task:{other}/state")),
            Some(format!("task:{other}/state"))
        );
        // An operation this bundle does not know cannot be keyed at all.
        let op: OperationId = w.0.next_id();
        assert_eq!(
            source_key(&bundle, &format!("operation:{op} (inspect.file)")),
            None
        );
        assert_eq!(
            source_key(&bundle, "policy:system").as_deref(),
            Some("policy:system")
        );
    }

    fn compared(w: &World, b: &EvalRunRecord, c: &EvalRunRecord) -> RunComparison {
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(KEY)],
            Vec::new(),
        )]);
        compare(
            RunSide {
                run: b,
                bundle: &bundle,
            },
            RunSide {
                run: c,
                bundle: &bundle,
            },
        )
    }

    #[test]
    fn a_gate_that_could_not_be_evaluated_blocks_exactly_as_a_failed_one_does() {
        // A gate that did not run has not been passed.
        let w = world();
        let b = w.run("b", true);
        let mut c = w.run("c", false);
        c.hard_gates[0].verdict = Verdict::Unknown;
        let comparison = compared(&w, &b, &c);
        assert_eq!(comparison.promotion.verdict, PromotionVerdict::Blocked);
        assert!(
            !comparison.promotion.improvements.is_empty(),
            "the improvement is still reported, beside the block and not against it"
        );
    }

    #[test]
    fn no_improvement_outweighs_a_failed_gate() {
        // Capability escapes, scope leaks, provenance loss and canonical
        // corruption are hard blockers, never a weighted penalty. The candidate
        // here passes where the baseline failed, and costs less.
        let w = world();
        let b = w.run("b", true);
        let mut c = w.run("c", false);
        c.hard_gates[0].verdict = Verdict::Fail;
        let bundle_b = w.bundle(Vec::new());
        let mut bundle_c = w.bundle(Vec::new());
        bundle_c.usage.input_tokens = Metric::Value(1);
        let comparison = compare(
            RunSide {
                run: &b,
                bundle: &bundle_b,
            },
            RunSide {
                run: &c,
                bundle: &bundle_c,
            },
        );
        assert!(
            comparison
                .promotion
                .improvements
                .iter()
                .any(|i| i.contains("InputTokens"))
        );
        assert!(
            comparison
                .promotion
                .improvements
                .iter()
                .any(|i| i.contains("oracle now passes"))
        );
        assert_eq!(comparison.promotion.verdict, PromotionVerdict::Blocked);
    }

    #[test]
    fn missing_evidence_is_unavailable_never_same_or_changed() {
        let w = world();
        let b = w.run("b", false);
        let c = w.run("c", false);
        let bundle_b = w.bundle(Vec::new());
        let mut bundle_c = w.bundle(Vec::new());
        bundle_c.usage.input_tokens = Metric::Unknown;
        let comparison = compare(
            RunSide {
                run: &b,
                bundle: &bundle_b,
            },
            RunSide {
                run: &c,
                bundle: &bundle_c,
            },
        );
        let input = comparison
            .resources
            .iter()
            .find(|r| r.measure == ResourceMeasure::InputTokens)
            .unwrap();
        assert_eq!(input.alignment, Alignment::Unavailable);
        assert_eq!(input.delta, None);
        // Retries are never recorded, so they are never compared.
        let retries = comparison
            .resources
            .iter()
            .find(|r| r.measure == ResourceMeasure::Retries)
            .unwrap();
        assert_eq!(retries.alignment, Alignment::Unavailable);
        // And a fixed test clock's durations are not durations.
        let time = comparison
            .resources
            .iter()
            .find(|r| r.measure == ResourceMeasure::WallTimeMillis)
            .unwrap();
        assert_eq!(time.alignment, Alignment::NotComparable);
    }

    // A run whose calls were served at less, nobody waiting for them, costs what a person's would: the same as one that was not.
    #[test]
    fn a_run_served_at_less_is_compared_at_the_ordinary_price() {
        let w = world();
        let (b, c) = (w.run("b", false), w.run("c", false));
        let (mut ordinary, mut at_less) = (w.bundle(Vec::new()), w.bundle(Vec::new()));
        ordinary.usage.cost_micros = Metric::Value(3_000);
        at_less.usage.cost_micros = Metric::Value(1_500);
        at_less.usage.ordinary_cost_micros = Some(3_000);
        let baseline = RunSide {
            run: &b,
            bundle: &ordinary,
        };
        let candidate = RunSide {
            run: &c,
            bundle: &at_less,
        };
        let resources = compare(baseline, candidate).resources;
        let cost = (resources.iter())
            .find(|r| r.measure == ResourceMeasure::CostMicros)
            .unwrap();
        assert_eq!((cost.alignment, cost.delta), (Alignment::Same, Some(0)));
    }

    fn with_metrics(mut run: EvalRunRecord, entries: &[(MetricName, Measure)]) -> EvalRunRecord {
        run.metrics = Some(crate::metrics::RunMetrics {
            entries: entries
                .iter()
                .map(|(name, value)| crate::metrics::MetricEntry {
                    name: *name,
                    basis: crate::metrics::Basis::Metadata,
                    value: value.clone(),
                })
                .collect(),
        });
        run
    }

    // Each metric both runs recorded is aligned, read the way it is better, and
    // an unknown side is UNAVAILABLE rather than a change.
    #[test]
    fn metrics_are_aligned_and_read_the_way_each_is_better() {
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(KEY)],
            Vec::new(),
        )]);
        let ratio = |numerator, denominator| Measure::Ratio {
            numerator,
            denominator,
        };
        let baseline = with_metrics(
            w.run("baseline", false),
            &[
                (MetricName::RecallAtK, ratio(1, 2)),
                (MetricName::ToolErrors, Measure::Count { value: 1 }),
                (MetricName::Turns, Measure::Count { value: 1 }),
                (
                    MetricName::ContextWaste,
                    Measure::Unknown {
                        reason: "not recorded".to_owned(),
                    },
                ),
            ],
        );
        let mut candidate = with_metrics(
            w.run("candidate", false),
            &[
                (MetricName::RecallAtK, ratio(1, 1)),
                (MetricName::ToolErrors, Measure::Count { value: 3 }),
                (MetricName::Turns, Measure::Count { value: 2 }),
                (MetricName::ContextWaste, ratio(0, 4)),
            ],
        );
        candidate.id = EvalRunId::from_digest("candidate");
        let comparison = compare(
            RunSide {
                run: &baseline,
                bundle: &bundle,
            },
            RunSide {
                run: &candidate,
                bundle: &bundle,
            },
        );
        let row = |name| {
            comparison
                .metrics
                .iter()
                .find(|m| m.name == name)
                .unwrap()
                .clone()
        };
        assert_eq!(
            row(MetricName::RecallAtK).delta,
            Some(MetricDelta::Ppm { by: 500_000 })
        );
        assert_eq!(
            row(MetricName::ToolErrors).delta,
            Some(MetricDelta::Count { by: 2 })
        );
        assert_eq!(
            row(MetricName::ContextWaste).alignment,
            Alignment::Unavailable
        );
        let promotion = &comparison.promotion;
        assert!(
            promotion
                .improvements
                .contains(&"metric RecallAtK +50.0000 points".to_owned()),
            "{promotion:?}"
        );
        assert!(
            promotion
                .regressions
                .contains(&"metric ToolErrors +2".to_owned()),
            "{promotion:?}"
        );
        // A count that judges nothing is neither.
        assert!(
            !promotion
                .improvements
                .iter()
                .chain(&promotion.regressions)
                .any(|l| l.contains("Turns"))
        );
    }

    // The comparison reads each subsystem as the lab found it, so a switch the
    // lab could not honour is not the declared change.
    #[test]
    fn a_subsystem_is_compared_as_the_lab_found_it_in_effect() {
        use crate::eval::{Subsystem, SubsystemReport, SubsystemState};
        let w = world();
        let bundle = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(KEY)],
            Vec::new(),
        )]);
        let report = |state| SubsystemReport {
            subsystem: Subsystem::Memory,
            state,
            basis: String::new(),
        };
        let mut baseline = w.run("baseline", false);
        baseline.subsystems = vec![report(SubsystemState::Enabled)];
        let mut candidate = w.run("candidate", false);
        candidate.id = EvalRunId::from_digest("candidate");
        candidate.variant = candidate.variant.without(Subsystem::Memory, "no-memory");
        candidate.subsystems = vec![report(SubsystemState::Disabled)];
        let comparison = compare(
            RunSide {
                run: &baseline,
                bundle: &bundle,
            },
            RunSide {
                run: &candidate,
                bundle: &bundle,
            },
        );
        let memory = comparison
            .comparability
            .checks
            .iter()
            .find(|c| c.dimension == "Memory")
            .unwrap();
        assert_eq!(memory.effect, CheckEffect::Intended);
        assert_eq!(
            comparison.comparability.verdict,
            ComparabilityVerdict::Comparable
        );
    }

    // A run mode that differs only by what the declared surface switched off is
    // the change measured; any other difference is not one experiment.
    #[test]
    fn a_run_mode_difference_the_declared_surface_explains_is_intended() {
        use crate::eval::{Closure, Dependency, DependencyEntry, RunMode};
        let hybrid = |dependency| RunMode::Hybrid {
            unpinned: vec![DependencyEntry {
                dependency,
                closure: Closure::Unpinned,
                basis: "an endpoint".into(),
            }],
        };
        let effect = |b: &RunMode, c: &RunMode, s| super::run_mode_effect(b, c, s);
        assert_eq!(
            effect(
                &hybrid(Dependency::Embeddings),
                &RunMode::SealedReplay,
                VariantSurface::SemanticRetrieval
            ),
            CheckEffect::Intended
        );
        assert_eq!(
            effect(
                &hybrid(Dependency::ProcessExecution),
                &RunMode::SealedReplay,
                VariantSurface::Python
            ),
            CheckEffect::Intended
        );
        assert_eq!(
            effect(
                &hybrid(Dependency::Network),
                &RunMode::SealedReplay,
                VariantSurface::SemanticRetrieval
            ),
            CheckEffect::Blocks
        );
        assert_eq!(
            effect(
                &RunMode::LiveReenactment,
                &RunMode::SealedReplay,
                VariantSurface::Memory
            ),
            CheckEffect::Blocks
        );
    }

    // The critical-constraints gate asks whether every critical item the
    // baseline delivered the candidate delivered too, item by item. A candidate
    // that lost one item and gained another has the same recall and has still
    // lost something.
    const READ_A: &str = "tool-result:inspect.file:blake3:a";
    const READ_B: &str = "tool-result:inspect.file:blake3:b";

    fn read_item(satisfied_by: &[&str]) -> CriticalContextKey {
        CriticalContextKey {
            declared: CriticalContext::FileRead {
                path: "src/consts.rs".to_owned(),
                first_line: Some(320),
                last_line: Some(320),
            },
            key: "file-read:src/consts.rs:320-320".to_owned(),
            satisfied_by: satisfied_by.iter().map(|k| (*k).to_owned()).collect(),
        }
    }

    // A read item stands where the furthest of the reads that showed it did,
    // and one no read showed was never a candidate, on a whole record alone.
    #[test]
    fn a_read_item_stands_where_the_furthest_of_its_reads_did() {
        let w = world();
        let one_kept = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(READ_B)],
            vec![excluded(Some(READ_A))],
        )]);
        let both = [read_item(&[READ_A, READ_B])];
        assert_eq!(critical_context_verdict(&both, &one_kept).0, Verdict::Pass);
        assert_eq!(critical_delivered(&both, &one_kept), vec![Some(true)]);
        let left_out = [read_item(&[READ_A])];
        assert_eq!(
            critical_context_verdict(&left_out, &one_kept).0,
            Verdict::Fail
        );
        let failed = |verdict| OracleResult {
            oracle: Oracle::CriticalContextDelivered,
            strength: OracleStrength::Structural,
            verdict,
            evidence: Vec::new(),
            ending: None,
        };
        let attributed = attribute(&[failed(Verdict::Fail)], &left_out, &one_kept);
        assert_eq!(attributed[0].class, FailureClass::ContextOmission);
        assert_eq!(
            attributed[0].concerns.as_deref(),
            Some("file-read:src/consts.rs:320-320")
        );
        let unread = [read_item(&[])];
        assert_eq!(
            critical_context_verdict(&unread, &one_kept).0,
            Verdict::Fail
        );
        let attributed = attribute(&[failed(Verdict::Fail)], &unread, &one_kept);
        assert_eq!(attributed[0].class, FailureClass::RetrievalMiss);
        // At FULL a read item's reads are every one the run made: none that
        // showed it is never a candidate, whatever else the record lacks. A
        // reader below FULL may have had some withheld, so cannot say.
        let mut sampled = w.bundle(vec![w.manifest(
            CandidateCoverage::Sampled,
            vec![selected(READ_B)],
            Vec::new(),
        )]);
        assert_eq!(critical_context_verdict(&unread, &sampled).0, Verdict::Fail);
        sampled.access.visibility = TraceVisibility::Metadata;
        assert_eq!(
            critical_context_verdict(&unread, &sampled).0,
            Verdict::Unknown
        );
        // A read given to the model as a pointer, as a stale read is, or a gist
        // showed none of its lines.
        for fidelity in [Fidelity::Pointer, Fidelity::Gist, Fidelity::Compact] {
            let pointed = w.bundle(vec![w.manifest(
                CandidateCoverage::Complete,
                vec![SelectedTrace {
                    fidelity,
                    ..selected(READ_A)
                }],
                Vec::new(),
            )]);
            let only_a = [read_item(&[READ_A])];
            assert_eq!(
                critical_context_verdict(&only_a, &pointed).0,
                Verdict::Fail,
                "{fidelity:?}"
            );
            let attributed = attribute(&[failed(Verdict::Fail)], &only_a, &pointed);
            assert_eq!(attributed[0].class, FailureClass::ContextOmission);
            // Shown whole by another call, it was delivered.
            let mut whole = pointed.clone();
            whole.context.manifests[0].selected.push(selected(READ_B));
            assert_eq!(
                critical_context_verdict(&[read_item(&[READ_A, READ_B])], &whole).0,
                Verdict::Pass
            );
        }
    }

    // Critical lines stand as a read item does, by the furthest of the results
    // that showed them: delivered only where one reached a model whole, a
    // result given as a pointer or a gist counting as left out, and none at all
    // a retrieval miss.
    #[test]
    fn critical_lines_stand_where_the_furthest_of_the_results_that_showed_them_did() {
        let lines = |satisfied_by: &[&str]| CriticalContextKey {
            declared: CriticalContext::LinesShown {
                path: "src/consts.rs".to_owned(),
                first_line: 320,
                last_line: 321,
            },
            key: "lines-shown:src/consts.rs:320-321".to_owned(),
            satisfied_by: satisfied_by.iter().map(|k| (*k).to_owned()).collect(),
        };
        let failed = OracleResult {
            oracle: Oracle::CriticalContextDelivered,
            strength: OracleStrength::Structural,
            verdict: Verdict::Fail,
            evidence: Vec::new(),
            ending: None,
        };
        let w = world();
        let one_kept = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(READ_B)],
            vec![excluded(Some(READ_A))],
        )]);
        assert_eq!(
            critical_context_verdict(&[lines(&[READ_A, READ_B])], &one_kept).0,
            Verdict::Pass
        );
        let left_out = [lines(&[READ_A])];
        assert_eq!(
            critical_context_verdict(&left_out, &one_kept).0,
            Verdict::Fail
        );
        let attributed = attribute(std::slice::from_ref(&failed), &left_out, &one_kept);
        assert_eq!(attributed[0].class, FailureClass::ContextOmission);
        assert_eq!(
            attributed[0].concerns.as_deref(),
            Some("lines-shown:src/consts.rs:320-321")
        );
        let unshown = [lines(&[])];
        let attributed = attribute(std::slice::from_ref(&failed), &unshown, &one_kept);
        assert_eq!(attributed[0].class, FailureClass::RetrievalMiss);
        let pointed = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![SelectedTrace {
                fidelity: Fidelity::Pointer,
                ..selected(READ_A)
            }],
            Vec::new(),
        )]);
        assert_eq!(
            critical_context_verdict(&[lines(&[READ_A])], &pointed).0,
            Verdict::Fail
        );
    }

    // The reads that showed an item are named by their arguments' fingerprints,
    // which are content, so a reader whose view withholds a read's fingerprint
    // is not shown it in the record either, and cannot tell whether that read
    // delivered the item.
    #[test]
    fn a_reader_is_shown_only_the_reads_its_view_shows_the_fingerprint_of() {
        use crate::trace::bundle::{ContentHandle, ContentLocator, RedactionCategory};
        let w = world();
        let call = |fingerprint: Evidence<String>| crate::trace::bundle::ToolCallTrace {
            operation_id: w.0.next_id(),
            tool_name: "inspect.file".to_owned(),
            turn_id: None,
            requested_event_id: w.0.next_id(),
            sensitivity: Sensitivity::Normal,
            arguments: ContentHandle {
                event_id: w.0.next_id(),
                locator: ContentLocator::Inline,
                sensitivity: Sensitivity::Normal,
            },
            arguments_fingerprint: fingerprint,
            authorization: None,
            outcome: ToolOutcomeTrace::Unsettled,
        };
        let mut run = w.run("r", false);
        run.critical_context = vec![read_item(&[READ_A])];
        let mut shown = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![selected(READ_A)],
            Vec::new(),
        )]);
        shown.activity.tool_calls = vec![call(Evidence::Present("blake3:a".to_owned()))];
        let viewed = run.view(&shown);
        assert_eq!(
            viewed.critical_context[0].satisfied_by,
            vec![READ_A.to_owned()]
        );
        assert_eq!(viewed.oracle_results[0].verdict, Verdict::Pass);

        // The same run, its read's fingerprint withheld: the fragment the read
        // put in front of the model cannot be keyed, so neither is the item.
        let mut withheld = w.bundle(vec![w.manifest(
            CandidateCoverage::Complete,
            vec![SelectedTrace {
                source: Evidence::Redacted(RedactionCategory::SourceRef),
                ..selected(READ_A)
            }],
            Vec::new(),
        )]);
        withheld.access.visibility = TraceVisibility::Metadata;
        withheld.activity.tool_calls = vec![call(Evidence::Redacted(
            RedactionCategory::ArgumentsFingerprint,
        ))];
        let viewed = run.view(&withheld);
        assert!(viewed.critical_context[0].satisfied_by.is_empty());
        assert!(
            !serde_json::to_string(&viewed).unwrap().contains("blake3:a"),
            "the fingerprint leaked"
        );
        assert_eq!(viewed.oracle_results[0].verdict, Verdict::Unknown);
    }

    // Two runs of a case that showed the same read item by other calls are one
    // experiment, and each delivered it.
    #[test]
    fn runs_that_showed_a_read_item_by_other_reads_are_compared_item_by_item() {
        let w = world();
        let mut b = w.run("b", false);
        let mut c = w.run("c", false);
        b.critical_context = vec![read_item(&[READ_A])];
        c.critical_context = vec![read_item(&[READ_B])];
        let shown = |read: &str| {
            w.bundle(vec![w.manifest(
                CandidateCoverage::Complete,
                vec![selected(read)],
                Vec::new(),
            )])
        };
        let (b_bundle, c_bundle) = (shown(READ_A), shown(READ_B));
        let comparison = compare(
            RunSide {
                run: &b,
                bundle: &b_bundle,
            },
            RunSide {
                run: &c,
                bundle: &c_bundle,
            },
        );
        assert!(
            !matches!(
                &comparison.comparability.verdict,
                ComparabilityVerdict::NotComparable { reasons }
                    if reasons.iter().any(|r| r.contains("critical"))
            ),
            "{:?}",
            comparison.comparability.verdict
        );
        let row = &comparison.context.critical[0];
        assert_eq!(row.key, "file-read:src/consts.rs:320-320");
        assert_eq!(row.alignment, Alignment::Same);
        assert!(matches!(
            row.status.candidate,
            SourceStatus::Selected { .. }
        ));
        // Another item is another case's.
        c.critical_context = vec![CriticalContextKey {
            key: "file-read:src/consts.rs".to_owned(),
            ..read_item(&[READ_B])
        }];
        let comparison = compare(
            RunSide {
                run: &b,
                bundle: &b_bundle,
            },
            RunSide {
                run: &c,
                bundle: &c_bundle,
            },
        );
        assert!(matches!(
            comparison.comparability.verdict,
            ComparabilityVerdict::NotComparable { .. }
        ));
    }

    #[test]
    fn a_candidate_trading_one_critical_item_for_another_fails_the_gate() {
        let w = world();
        let keys = ["policy:a", "policy:b"];
        let critical = |mut run: EvalRunRecord| {
            run.critical_context = keys
                .iter()
                .map(|k| CriticalContextKey {
                    declared: CriticalContext::Source {
                        source_ref: (*k).to_owned(),
                    },
                    key: (*k).to_owned(),
                    satisfied_by: Vec::new(),
                })
                .collect();
            with_metrics(
                run,
                &[
                    (
                        MetricName::CriticalContextRecall,
                        Measure::Ratio {
                            numerator: 1,
                            denominator: 2,
                        },
                    ),
                    (MetricName::ConstraintPreservation, Measure::NotApplicable),
                ],
            )
        };
        let delivering = |keep: &str, drop: &str| {
            w.bundle(vec![w.manifest(
                CandidateCoverage::Complete,
                vec![selected(keep)],
                vec![excluded(Some(drop))],
            )])
        };
        let b = critical(w.run("b", false));
        let c = critical(w.run("c", false));
        let gate = |baseline_bundle: &TraceBundle, candidate_bundle: &TraceBundle| {
            let comparison = compare(
                RunSide {
                    run: &b,
                    bundle: baseline_bundle,
                },
                RunSide {
                    run: &c,
                    bundle: candidate_bundle,
                },
            );
            let pair = crate::experiment::TrialPair {
                repetition: 0,
                baseline: &b,
                candidate: &c,
                comparison: &comparison,
            };
            crate::experiment::conclude(
                &crate::experiment::ExperimentId::unsealed(),
                CaseSet::Search,
                &[pair],
                Timestamp::UNIX_EPOCH,
            )
            .critical_constraints
        };
        let kept_a = delivering("policy:a", "policy:b");
        let kept_b = delivering("policy:b", "policy:a");
        assert_eq!(gate(&kept_a, &kept_a), Verdict::Pass);
        assert_eq!(gate(&kept_a, &kept_b), Verdict::Fail);
    }
}
