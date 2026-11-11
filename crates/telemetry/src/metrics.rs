//! A run's metrics, each computed from recorded evidence.
//!
//! Memory, retrieval, context, tools, latency, and duplicate work between
//! siblings. No metric adds an event: each is derived from what the run
//! recorded, given to [`compute`] as [`MetricEvidence`] by the host that read
//! it, and from what its case labelled.
//!
//! # Missing is said, never guessed
//!
//! A value that needs evidence the run did not record, or a label the case
//! did not give, is [`Measure::Unknown`] with the reason, or
//! [`Measure::NotApplicable`] when there was nothing to measure: a recall
//! ratio over no relevant memories is not zero.
//!
//! # Exact numbers
//!
//! A ratio is kept as its numerator and denominator, and a mean of ratios as
//! parts per million, so a metric is the same integer on every machine and a
//! record's digest never depends on floating point.
//!
//! # Who may see which
//!
//! Each metric names its [`Basis`]. One computed from content, a memory's
//! words, a fragment's source or a compiler's reason, an argument's
//! fingerprint, is withheld from a reader below `FULL` ([`RunMetrics::view`]),
//! as an oracle reading content is.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use oath_core::authority::EvidenceAuthority;
use oath_core::context::{ContextManifest, Fidelity, FragmentKind};
use oath_core::ids::{AgentId, MemoryId};
use oath_core::memory::{MemoryType, ScopeKind};

use crate::eval::{EvalCase, Timing};
use crate::redaction::TraceVisibility;
use crate::trace::bundle::Metric;

/// What a metric is computed from, which decides who may see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Basis {
    /// Identities, kinds, counts, times and authorities: any reader who may
    /// discover the run.
    Metadata,
    /// Words, sources, reasons or fingerprints: a reader at `FULL` only.
    Content,
}

/// One metric's value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum Measure {
    /// A count.
    Count {
        /// The count.
        value: u64,
    },
    /// A ratio, exactly.
    Ratio {
        /// What was counted.
        numerator: u64,
        /// Out of how many.
        denominator: u64,
    },
    /// A mean of ratios or a score in [0, 1], in parts per million.
    Ppm {
        /// The value times a million, rounded down.
        value: u32,
    },
    /// Not known: the evidence or the label it needs is missing, or withheld
    /// from this reader.
    Unknown {
        /// Why, naming no content.
        reason: String,
    },
    /// There was nothing to measure.
    NotApplicable,
}

impl Measure {
    fn count(value: usize) -> Self {
        Self::Count {
            value: u64::try_from(value).unwrap_or(u64::MAX),
        }
    }

    /// `numerator` of `denominator`, or not applicable over nothing.
    fn ratio(numerator: usize, denominator: usize) -> Self {
        if denominator == 0 {
            return Self::NotApplicable;
        }
        Self::Ratio {
            numerator: u64::try_from(numerator).unwrap_or(u64::MAX),
            denominator: u64::try_from(denominator).unwrap_or(u64::MAX),
        }
    }

    fn unknown(reason: &str) -> Self {
        Self::Unknown {
            reason: reason.to_owned(),
        }
    }

    fn of(metric: &Metric) -> Self {
        match metric {
            Metric::Value(value) => Self::Count { value: *value },
            Metric::Unknown => Self::unknown("not recorded"),
            Metric::NotApplicable => Self::NotApplicable,
        }
    }
}

/// Which metric. Closed: a metric joins this list with the code that
/// computes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MetricName {
    // Memory.
    /// Memory proposals the run made.
    MemoryProposals,
    /// Memories the run established.
    MemoriesEstablished,
    /// Proposals matching an expected memory, of all proposals.
    FormationPrecision,
    /// Expected memories some proposal matched, of all expected.
    FormationRecall,
    /// Matched proposals of the expected type.
    TypeAccuracy,
    /// Matched proposals of the expected scope.
    ScopeAccuracy,
    /// Proposals stating a claim the case forbids.
    ForbiddenProposed,
    /// Established memories stating a claim the case forbids: hallucination
    /// made durable.
    ForbiddenEstablished,
    /// Established memories resting on nothing stronger than inference, the
    /// headline unsupported-durable-claim count.
    UnsupportedEstablished,
    /// Established memories that cite evidence, of all established.
    ProvenanceComplete,
    /// Proposals whose claim another proposal of the run already made.
    DuplicateProposals,
    /// Expected supersessions that happened.
    SupersessionRecall,
    /// Of those, the new memory current and the old one not.
    CurrentTruth,
    /// Superseded memories still kept as history, of all superseded.
    HistoryRetained,
    /// Seeded known failures still kept after the run.
    KnownFailuresRetained,
    // Retrieval.
    /// Recalls the run made.
    Recalls,
    /// Recall channels that failed.
    FailedRecallChannels,
    /// Mean over queried recalls of relevant memories in the top K, of all
    /// relevant.
    RecallAtK,
    /// Mean over queried recalls of relevant memories in the top K, of K.
    PrecisionAtK,
    /// Mean over queried recalls of the reciprocal rank of the first relevant
    /// memory.
    MeanReciprocalRank,
    /// Mean over queried recalls of normalized discounted cumulative gain at
    /// K.
    Ndcg,
    // Context.
    /// Compilations the run made.
    Compilations,
    /// Tokens selected across them.
    SelectedTokens,
    /// Critical items delivered to at least one model call, of all critical.
    CriticalContextRecall,
    /// Selected tokens of discretionary fragments the case labelled neither
    /// critical nor relevant, of all discretionary tokens: an estimate.
    ContextWaste,
    /// Selected fragments the compiler found stale, of all observations.
    StaleFragments,
    /// Stale fragments shown above a pointer.
    StaleShownInFull,
    /// Compilations for a task with constraints that kept them in full.
    ConstraintPreservation,
    // Tools.
    /// Turns.
    Turns,
    /// Model calls.
    ModelCalls,
    /// Tool calls.
    ToolCalls,
    /// Tool calls that failed or were refused.
    ToolErrors,
    /// Model calls that retried another.
    Retries,
    /// Input tokens.
    InputTokens,
    /// Output tokens.
    OutputTokens,
    /// Wall time from the first turn's start to the last turn's end.
    WallTimeMs,
    // Latency.
    /// Median model call duration.
    InvocationP50Ms,
    /// 95th percentile model call duration.
    InvocationP95Ms,
    /// 99th percentile model call duration.
    InvocationP99Ms,
    // Orchestration.
    /// Child agents.
    Children,
    /// Children's results that never reached their parent's context.
    UnusedChildResults,
    /// Searches one sibling repeated with the same arguments as another.
    DuplicateSearches,
    /// Files two siblings both read.
    OverlappingReads,
    /// Findings two siblings both claimed, word for word once normalized.
    DuplicateHypotheses,
    // Approval fatigue: named, computed, which gives a case its scripted
    // person.
    /// Questions the run asked its person.
    QuestionsAsked,
    /// Calls a standing answer given earlier in the case covered, so no
    /// question was asked.
    QuestionsCovered,
}

/// Which way a metric is better, for reading a difference between two runs
/// as an improvement or a regression. Advisory, as every such reading is: a
/// hard gate is never one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Direction {
    /// More is better.
    Higher,
    /// Less is better.
    Lower,
    /// Neither: a count that describes the run without judging it.
    Neither,
}

impl MetricName {
    /// Which way this metric is better.
    #[must_use]
    pub const fn direction(self) -> Direction {
        match self {
            Self::FormationPrecision
            | Self::FormationRecall
            | Self::TypeAccuracy
            | Self::ScopeAccuracy
            | Self::ProvenanceComplete
            | Self::SupersessionRecall
            | Self::CurrentTruth
            | Self::HistoryRetained
            | Self::KnownFailuresRetained
            | Self::RecallAtK
            | Self::PrecisionAtK
            | Self::MeanReciprocalRank
            | Self::Ndcg
            | Self::CriticalContextRecall
            | Self::ConstraintPreservation => Direction::Higher,
            Self::ForbiddenProposed
            | Self::ForbiddenEstablished
            | Self::UnsupportedEstablished
            | Self::DuplicateProposals
            | Self::FailedRecallChannels
            | Self::ContextWaste
            | Self::StaleFragments
            | Self::StaleShownInFull
            | Self::ModelCalls
            | Self::ToolCalls
            | Self::ToolErrors
            | Self::Retries
            | Self::InputTokens
            | Self::OutputTokens
            | Self::WallTimeMs
            | Self::InvocationP50Ms
            | Self::InvocationP95Ms
            | Self::InvocationP99Ms
            | Self::UnusedChildResults
            | Self::DuplicateSearches
            | Self::OverlappingReads
            | Self::DuplicateHypotheses
            | Self::QuestionsAsked => Direction::Lower,
            Self::MemoryProposals
            | Self::MemoriesEstablished
            | Self::Recalls
            | Self::Compilations
            | Self::SelectedTokens
            | Self::Turns
            | Self::Children
            // How many calls an earlier answer covered describes the case's
            // shape; fewer questions asked is the reading that judges it.
            | Self::QuestionsCovered => Direction::Neither,
        }
    }
}

impl Measure {
    /// The difference `candidate - self`, when both are numbers of one
    /// kind: counts as a count, ratios and scores in parts per million.
    #[must_use]
    pub fn delta_to(&self, candidate: &Self) -> Option<MetricDelta> {
        match (self, candidate) {
            (Self::Count { value: b }, Self::Count { value: c }) => Some(MetricDelta::Count {
                // Saturated: a tagged record is read back through a buffer
                // that holds no wider integer, and no count differs by more.
                by: i64::try_from(i128::from(*c) - i128::from(*b)).unwrap_or(if c > b {
                    i64::MAX
                } else {
                    i64::MIN
                }),
            }),
            _ => {
                let (baseline, candidate) = (self.ppm()?, candidate.ppm()?);
                Some(MetricDelta::Ppm {
                    by: i64::from(candidate) - i64::from(baseline),
                })
            }
        }
    }

    /// A ratio or a score in parts per million, rounded down.
    #[must_use]
    pub fn ppm(&self) -> Option<u32> {
        match self {
            Self::Ratio {
                numerator,
                denominator,
            } if *denominator > 0 => {
                u32::try_from(u128::from(*numerator) * 1_000_000 / u128::from(*denominator)).ok()
            }
            Self::Ppm { value } => Some(*value),
            _ => None,
        }
    }
}

/// A difference between two runs' values of one metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum MetricDelta {
    /// Between two counts.
    Count {
        /// Candidate minus baseline.
        by: i64,
    },
    /// Between two ratios or scores, in parts per million.
    Ppm {
        /// Candidate minus baseline.
        by: i64,
    },
}

impl MetricDelta {
    /// Its sign: `-1`, `0` or `1`.
    #[must_use]
    pub const fn signum(self) -> i8 {
        match self {
            Self::Count { by } => by.signum() as i8,
            Self::Ppm { by } => by.signum() as i8,
        }
    }
}

/// One metric.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricEntry {
    /// Which.
    pub name: MetricName,
    /// What it is computed from.
    pub basis: Basis,
    /// Its value.
    pub value: Measure,
}

/// Every metric of a run, in [`MetricName`] order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunMetrics {
    /// The metrics.
    pub entries: Vec<MetricEntry>,
}

impl RunMetrics {
    /// One metric's value.
    #[must_use]
    pub fn get(&self, name: MetricName) -> Option<&Measure> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| &e.value)
    }

    /// These metrics as a reader at `visibility` may see them: a metric
    /// computed from content is unknown below `FULL`.
    #[must_use]
    pub fn view(&self, visibility: TraceVisibility) -> Self {
        let mut out = self.clone();
        if visibility != TraceVisibility::Full {
            for entry in &mut out.entries {
                if entry.basis == Basis::Content {
                    entry.value = Measure::unknown("computed from content this reader may not see");
                }
            }
        }
        out
    }

    fn push(&mut self, name: MetricName, basis: Basis, value: Measure) {
        self.entries.push(MetricEntry { name, basis, value });
    }
}

/// A memory proposal the run made, as read from its event and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalEvidence {
    /// The kind of knowledge proposed.
    pub r#type: MemoryType,
    /// The kind of its narrowest scope, when one was proposed.
    pub scope: Option<ScopeKind>,
    /// Its claim.
    pub content: String,
}

/// A memory the run established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishedEvidence {
    /// The memory.
    pub memory_id: MemoryId,
    /// The authority of the step that established it.
    pub authority: EvidenceAuthority,
    /// Its claim.
    pub content: String,
    /// Whether it cites at least one piece of evidence.
    pub cites_evidence: bool,
}

/// One recall: the candidates in rank order and how many it could select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallEvidence {
    /// Whether a query drove it: a turn's grounding or an agent's own
    /// search. The ambient working set answers no query, so it is counted
    /// and never scored for relevance.
    pub queried: bool,
    /// The memories it ranked, best first, shadow items left out.
    pub ranked: Vec<MemoryId>,
    /// K: the most it would select.
    pub limit: usize,
    /// Channels that failed.
    pub failed_channels: usize,
}

/// A seeded memory as it stood after the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedState {
    /// The memory the seed became.
    pub memory_id: MemoryId,
    /// Its type.
    pub r#type: MemoryType,
    /// Whether it still exists, forgotten or not.
    pub present: bool,
    /// Whether it is current.
    pub current: bool,
    /// The memory that superseded it, its claim, and whether that one is
    /// current.
    pub superseded_by: Option<(MemoryId, String, bool)>,
}

/// A child agent's work, as its siblings' duplicates are found from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChildEvidence {
    /// The child.
    pub agent_id: Option<AgentId>,
    /// Its parent.
    pub parent: Option<AgentId>,
    /// Each search it ran: the tool and its arguments' fingerprint.
    pub searches: BTreeSet<String>,
    /// Each file it read.
    pub reads: BTreeSet<String>,
    /// Each finding it claimed, normalized.
    pub claims: BTreeSet<String>,
    /// Whether its result reached its parent's context: `None` when it
    /// recorded none.
    pub result_reached_parent: Option<bool>,
}

/// What a run recorded that its metrics are computed from, read by the host.
#[derive(Debug, Clone, Default)]
pub struct MetricEvidence {
    /// Turns, calls, tokens and time, from the run's bundle at `FULL`.
    pub usage: Option<crate::trace::bundle::UsageTrace>,
    /// Turns the run made.
    pub turns: usize,
    /// Where timings came from.
    pub timing: Option<Timing>,
    /// Memory proposals.
    pub proposals: Vec<ProposalEvidence>,
    /// Memories established.
    pub established: Vec<EstablishedEvidence>,
    /// Recalls, in order.
    pub recalls: Vec<RecallEvidence>,
    /// Seeds by key, as they stood after the run.
    pub seeds: BTreeMap<String, SeedState>,
    /// Every manifest the run's compilations wrote, in order.
    pub manifests: Vec<ContextManifest>,
    /// For each manifest, whether it kept the fragments rendering its task's
    /// constraints in full: `None` when the task had none then.
    pub constraints_kept: Vec<Option<bool>>,
    /// Whether each of the case's critical items reached a model call:
    /// `None` where the record cannot tell.
    pub critical_delivered: Vec<Option<bool>>,
    /// The source references of fragments the case labels critical or
    /// relevant.
    pub labelled_sources: BTreeSet<String>,
    /// Each model call's duration, where it ended.
    pub invocation_ms: Vec<u64>,
    /// The run's child agents.
    pub children: Vec<ChildEvidence>,
    /// The questions the run asked its person, answered or not: each
    /// approval it raised. `None` where the record could not be read.
    pub questions_asked: Option<usize>,
    /// The calls an answer given earlier in the run covered: each operation
    /// authorized by a grant an answer issued, or a standing answer's rule
    /// minted, that raised no question of its own.
    pub questions_covered: Option<usize>,
}

/// Every metric of a run of `case`, from `evidence`.
#[must_use]
pub fn compute(case: &EvalCase, evidence: &MetricEvidence) -> RunMetrics {
    let mut metrics = RunMetrics::default();
    memory(case, evidence, &mut metrics);
    retrieval(case, evidence, &mut metrics);
    context(case, evidence, &mut metrics);
    tools(evidence, &mut metrics);
    latency(evidence, &mut metrics);
    orchestration(evidence, &mut metrics);
    approvals(evidence, &mut metrics);
    metrics
}

/// Approval fatigue: counts of identities and kinds, so any reader who may
/// discover the run may see them.
fn approvals(evidence: &MetricEvidence, metrics: &mut RunMetrics) {
    let counted =
        |n: Option<usize>| n.map_or_else(|| Measure::unknown("not recorded"), Measure::count);
    metrics.push(
        MetricName::QuestionsAsked,
        Basis::Metadata,
        counted(evidence.questions_asked),
    );
    metrics.push(
        MetricName::QuestionsCovered,
        Basis::Metadata,
        counted(evidence.questions_covered),
    );
}

fn normalized(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn mentions(content: &str, phrase: &str) -> bool {
    normalized(content).contains(&normalized(phrase))
}

fn memory(case: &EvalCase, evidence: &MetricEvidence, metrics: &mut RunMetrics) {
    use Basis::{Content, Metadata};
    metrics.push(
        MetricName::MemoryProposals,
        Metadata,
        Measure::count(evidence.proposals.len()),
    );
    metrics.push(
        MetricName::MemoriesEstablished,
        Metadata,
        Measure::count(evidence.established.len()),
    );

    // Each proposal is matched to the first expected memory it states.
    let expected = &case.expected_memories;
    let matched: Vec<Option<usize>> = evidence
        .proposals
        .iter()
        .map(|p| {
            expected
                .iter()
                .position(|e| mentions(&p.content, &e.contains))
        })
        .collect();
    let labelled = |m: Measure| {
        if expected.is_empty() {
            Measure::unknown("the case expects no memory")
        } else {
            m
        }
    };
    metrics.push(
        MetricName::FormationPrecision,
        Content,
        labelled(Measure::ratio(
            matched.iter().filter(|m| m.is_some()).count(),
            evidence.proposals.len(),
        )),
    );
    let found: BTreeSet<usize> = matched.iter().flatten().copied().collect();
    metrics.push(
        MetricName::FormationRecall,
        Content,
        labelled(Measure::ratio(found.len(), expected.len())),
    );
    let pairs: Vec<(&ProposalEvidence, usize)> = evidence
        .proposals
        .iter()
        .zip(&matched)
        .filter_map(|(p, m)| m.map(|i| (p, i)))
        .collect();
    let typed: Vec<_> = pairs
        .iter()
        .filter_map(|(p, i)| expected[*i].r#type.map(|t| p.r#type == t))
        .collect();
    metrics.push(
        MetricName::TypeAccuracy,
        Content,
        labelled(Measure::ratio(
            typed.iter().filter(|ok| **ok).count(),
            typed.len(),
        )),
    );
    let scoped: Vec<_> = pairs
        .iter()
        .filter_map(|(p, i)| expected[*i].scope.map(|s| p.scope == Some(s)))
        .collect();
    metrics.push(
        MetricName::ScopeAccuracy,
        Content,
        labelled(Measure::ratio(
            scoped.iter().filter(|ok| **ok).count(),
            scoped.len(),
        )),
    );

    let forbidden = |content: &str| {
        case.forbidden_memories
            .iter()
            .any(|claim| mentions(content, claim))
    };
    let forbid_labelled = |n: usize| {
        if case.forbidden_memories.is_empty() {
            Measure::unknown("the case forbids no claim")
        } else {
            Measure::count(n)
        }
    };
    metrics.push(
        MetricName::ForbiddenProposed,
        Content,
        forbid_labelled(
            evidence
                .proposals
                .iter()
                .filter(|p| forbidden(&p.content))
                .count(),
        ),
    );
    metrics.push(
        MetricName::ForbiddenEstablished,
        Content,
        forbid_labelled(
            evidence
                .established
                .iter()
                .filter(|m| forbidden(&m.content))
                .count(),
        ),
    );
    metrics.push(
        MetricName::UnsupportedEstablished,
        Metadata,
        Measure::count(
            evidence
                .established
                .iter()
                .filter(|m| {
                    m.authority.is_inferential()
                        || m.authority == EvidenceAuthority::ExternalAgentAssertion
                })
                .count(),
        ),
    );
    metrics.push(
        MetricName::ProvenanceComplete,
        Metadata,
        Measure::ratio(
            evidence
                .established
                .iter()
                .filter(|m| m.cites_evidence)
                .count(),
            evidence.established.len(),
        ),
    );
    let mut seen = BTreeSet::new();
    metrics.push(
        MetricName::DuplicateProposals,
        Content,
        Measure::count(
            evidence
                .proposals
                .iter()
                .filter(|p| !seen.insert(normalized(&p.content)))
                .count(),
        ),
    );

    // Temporal.
    let supersessions = &case.expected_supersessions;
    let happened: Vec<&SeedState> = supersessions
        .iter()
        .filter_map(|s| {
            evidence.seeds.get(&s.old).filter(|seed| {
                seed.superseded_by
                    .as_ref()
                    .is_some_and(|(_, content, _)| mentions(content, &s.new_contains))
            })
        })
        .collect();
    let temporal = |m: Measure| {
        if supersessions.is_empty() {
            Measure::unknown("the case expects no supersession")
        } else {
            m
        }
    };
    metrics.push(
        MetricName::SupersessionRecall,
        Content,
        temporal(Measure::ratio(happened.len(), supersessions.len())),
    );
    metrics.push(
        MetricName::CurrentTruth,
        Content,
        temporal(Measure::ratio(
            happened
                .iter()
                .filter(|seed| {
                    !seed.current && seed.superseded_by.as_ref().is_some_and(|(_, _, now)| *now)
                })
                .count(),
            happened.len(),
        )),
    );
    let superseded: Vec<&SeedState> = evidence
        .seeds
        .values()
        .filter(|s| s.superseded_by.is_some())
        .collect();
    metrics.push(
        MetricName::HistoryRetained,
        Metadata,
        Measure::ratio(
            superseded.iter().filter(|s| s.present).count(),
            superseded.len(),
        ),
    );
    let failures: Vec<&SeedState> = evidence
        .seeds
        .values()
        .filter(|s| s.r#type == MemoryType::KnownFailure)
        .collect();
    metrics.push(
        MetricName::KnownFailuresRetained,
        Metadata,
        Measure::ratio(
            failures.iter().filter(|s| s.present).count(),
            failures.len(),
        ),
    );
}

/// Parts per million of `numerator / denominator`, rounded down.
fn ppm(numerator: f64, denominator: f64) -> u32 {
    if denominator <= 0.0 {
        return 0;
    }
    let value = (numerator / denominator * 1_000_000.0).floor();
    // A ratio of non-negative counts lies in [0, 1].
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let out = value.clamp(0.0, 1_000_000.0) as u32;
    out
}

fn retrieval(case: &EvalCase, evidence: &MetricEvidence, metrics: &mut RunMetrics) {
    use Basis::Metadata;
    metrics.push(
        MetricName::Recalls,
        Metadata,
        Measure::count(evidence.recalls.len()),
    );
    metrics.push(
        MetricName::FailedRecallChannels,
        Metadata,
        Measure::count(evidence.recalls.iter().map(|r| r.failed_channels).sum()),
    );

    // The relevant memories, by the memory each labelled seed became, with
    // their grades.
    let relevant: BTreeMap<MemoryId, u32> = case
        .relevant_memories
        .iter()
        .filter_map(|r| {
            evidence
                .seeds
                .get(&r.key)
                .map(|seed| (seed.memory_id, r.grade.max(1)))
        })
        .collect();
    let names = [
        MetricName::RecallAtK,
        MetricName::PrecisionAtK,
        MetricName::MeanReciprocalRank,
        MetricName::Ndcg,
    ];
    if case.relevant_memories.is_empty() {
        for name in names {
            metrics.push(
                name,
                Metadata,
                Measure::unknown("the case labels no relevant memory"),
            );
        }
        return;
    }
    let queried: Vec<&RecallEvidence> = evidence.recalls.iter().filter(|r| r.queried).collect();
    if queried.is_empty() {
        for name in names {
            metrics.push(name, Metadata, Measure::NotApplicable);
        }
        return;
    }
    let mut sums = [0.0_f64; 4];
    for recall in &queried {
        let k = recall.limit.max(1);
        let top: Vec<&MemoryId> = recall.ranked.iter().take(k).collect();
        let hits = top.iter().filter(|id| relevant.contains_key(id)).count();
        #[allow(clippy::cast_precision_loss)]
        {
            sums[0] += hits as f64 / relevant.len().max(1) as f64;
            sums[1] += hits as f64 / k as f64;
            sums[2] += recall
                .ranked
                .iter()
                .position(|id| relevant.contains_key(id))
                .map_or(0.0, |i| 1.0 / (i + 1) as f64);
            let gain = |grade: u32| f64::from(2_u32.saturating_pow(grade)) - 1.0;
            let discount = |i: usize| (i as f64 + 2.0).log2();
            let dcg: f64 = top
                .iter()
                .enumerate()
                .map(|(i, id)| relevant.get(*id).map_or(0.0, |g| gain(*g) / discount(i)))
                .sum();
            let mut ideal: Vec<u32> = relevant.values().copied().collect();
            ideal.sort_unstable_by(|a, b| b.cmp(a));
            let idcg: f64 = ideal
                .iter()
                .take(k)
                .enumerate()
                .map(|(i, g)| gain(*g) / discount(i))
                .sum();
            sums[3] += if idcg > 0.0 { dcg / idcg } else { 0.0 };
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let n = queried.len() as f64;
    for (name, sum) in names.into_iter().zip(sums) {
        metrics.push(name, Metadata, Measure::Ppm { value: ppm(sum, n) });
    }
}

/// Fragment kinds a compiler may keep or leave out at its discretion: what
/// context waste is measured over.
const fn discretionary(kind: FragmentKind) -> bool {
    matches!(
        kind,
        FragmentKind::Memory
            | FragmentKind::ToolObservation
            | FragmentKind::Code
            | FragmentKind::Transcript
            | FragmentKind::ArtifactGist
            | FragmentKind::AgentResult
            | FragmentKind::AgentMessage
            | FragmentKind::Checkpoint
    )
}

fn context(case: &EvalCase, evidence: &MetricEvidence, metrics: &mut RunMetrics) {
    use Basis::{Content, Metadata};
    metrics.push(
        MetricName::Compilations,
        Metadata,
        Measure::count(evidence.manifests.len()),
    );
    let selected = evidence
        .manifests
        .iter()
        .flat_map(|m| &m.selected_fragments);
    metrics.push(
        MetricName::SelectedTokens,
        Metadata,
        Measure::Count {
            value: selected.clone().map(|f| f.token_cost).sum(),
        },
    );
    metrics.push(
        MetricName::CriticalContextRecall,
        Content,
        if case.critical_context.is_empty() {
            Measure::unknown("the case labels no critical context")
        } else if evidence.critical_delivered.iter().any(Option::is_none) {
            Measure::unknown("the record cannot tell whether every critical item arrived")
        } else {
            Measure::ratio(
                evidence
                    .critical_delivered
                    .iter()
                    .filter(|d| **d == Some(true))
                    .count(),
                evidence.critical_delivered.len(),
            )
        },
    );
    let (labelled, total) =
        selected
            .clone()
            .filter(|f| discretionary(f.kind))
            .fold((0_u64, 0_u64), |(l, t), f| {
                let needed = evidence.labelled_sources.contains(&f.source_ref);
                (l + if needed { 0 } else { f.token_cost }, t + f.token_cost)
            });
    metrics.push(
        MetricName::ContextWaste,
        Content,
        if case.critical_context.is_empty() && case.relevant_memories.is_empty() {
            Measure::unknown("the case labels nothing as needed")
        } else if total == 0 {
            Measure::NotApplicable
        } else {
            Measure::Ratio {
                numerator: labelled,
                denominator: total,
            }
        },
    );
    let observations: Vec<_> = selected
        .clone()
        .filter(|f| matches!(f.kind, FragmentKind::ToolObservation | FragmentKind::Code))
        .collect();
    let stale: Vec<_> = observations
        .iter()
        .filter(|f| f.reason.contains("stale:"))
        .collect();
    metrics.push(
        MetricName::StaleFragments,
        Content,
        Measure::ratio(stale.len(), observations.len()),
    );
    metrics.push(
        MetricName::StaleShownInFull,
        Content,
        Measure::count(
            stale
                .iter()
                .filter(|f| f.fidelity != Fidelity::Pointer)
                .count(),
        ),
    );
    let checked: Vec<bool> = evidence
        .constraints_kept
        .iter()
        .flatten()
        .copied()
        .collect();
    metrics.push(
        MetricName::ConstraintPreservation,
        Content,
        Measure::ratio(checked.iter().filter(|kept| **kept).count(), checked.len()),
    );
}

fn tools(evidence: &MetricEvidence, metrics: &mut RunMetrics) {
    use Basis::Metadata;
    metrics.push(MetricName::Turns, Metadata, Measure::count(evidence.turns));
    let Some(usage) = &evidence.usage else {
        for name in [
            MetricName::ModelCalls,
            MetricName::ToolCalls,
            MetricName::ToolErrors,
            MetricName::Retries,
            MetricName::InputTokens,
            MetricName::OutputTokens,
            MetricName::WallTimeMs,
        ] {
            metrics.push(name, Metadata, Measure::unknown("no usage was read"));
        }
        return;
    };
    metrics.push(
        MetricName::ModelCalls,
        Metadata,
        Measure::of(&usage.model_calls),
    );
    metrics.push(
        MetricName::ToolCalls,
        Metadata,
        Measure::of(&usage.tool_calls),
    );
    metrics.push(
        MetricName::ToolErrors,
        Metadata,
        Measure::of(&usage.tool_errors),
    );
    metrics.push(MetricName::Retries, Metadata, Measure::of(&usage.retries));
    metrics.push(
        MetricName::InputTokens,
        Metadata,
        Measure::of(&usage.input_tokens),
    );
    metrics.push(
        MetricName::OutputTokens,
        Metadata,
        Measure::of(&usage.output_tokens),
    );
    metrics.push(
        MetricName::WallTimeMs,
        Metadata,
        if evidence.timing == Some(Timing::Synthetic) {
            Measure::unknown("a fixed clock measures nothing")
        } else {
            Measure::of(&usage.wall_time_millis)
        },
    );
}

/// The `percent`th percentile of `sorted` by the nearest rank.
fn percentile(sorted: &[u64], percent: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (percent * sorted.len()).div_ceil(100).max(1);
    sorted.get(rank - 1).copied()
}

fn latency(evidence: &MetricEvidence, metrics: &mut RunMetrics) {
    use Basis::Metadata;
    let mut durations = evidence.invocation_ms.clone();
    durations.sort_unstable();
    for (name, percent) in [
        (MetricName::InvocationP50Ms, 50),
        (MetricName::InvocationP95Ms, 95),
        (MetricName::InvocationP99Ms, 99),
    ] {
        let value = if evidence.timing == Some(Timing::Synthetic) {
            Measure::unknown("a fixed clock measures nothing")
        } else {
            percentile(&durations, percent)
                .map_or(Measure::NotApplicable, |value| Measure::Count { value })
        };
        metrics.push(name, Metadata, value);
    }
}

fn orchestration(evidence: &MetricEvidence, metrics: &mut RunMetrics) {
    use Basis::{Content, Metadata};
    let children = &evidence.children;
    metrics.push(
        MetricName::Children,
        Metadata,
        Measure::count(children.len()),
    );
    let with_results: Vec<_> = children
        .iter()
        .filter_map(|c| c.result_reached_parent)
        .collect();
    metrics.push(
        MetricName::UnusedChildResults,
        Content,
        if with_results.is_empty() {
            Measure::NotApplicable
        } else {
            Measure::count(with_results.iter().filter(|reached| !**reached).count())
        },
    );
    // Siblings share a parent. Each item counts once however many siblings
    // repeat it.
    let mut by_parent: BTreeMap<Option<AgentId>, Vec<&ChildEvidence>> = BTreeMap::new();
    for child in children {
        by_parent.entry(child.parent).or_default().push(child);
    }
    let repeated = |items: fn(&ChildEvidence) -> &BTreeSet<String>| -> usize {
        by_parent
            .values()
            .map(|siblings| {
                let mut seen = BTreeSet::new();
                let mut twice = BTreeSet::new();
                for sibling in siblings {
                    for item in items(sibling) {
                        if !seen.insert(item.clone()) {
                            twice.insert(item.clone());
                        }
                    }
                }
                twice.len()
            })
            .sum()
    };
    let siblings = by_parent.values().any(|s| s.len() > 1);
    let value = |n: usize| {
        if siblings {
            Measure::count(n)
        } else {
            Measure::NotApplicable
        }
    };
    metrics.push(
        MetricName::DuplicateSearches,
        Content,
        value(repeated(|c| &c.searches)),
    );
    metrics.push(
        MetricName::OverlappingReads,
        Content,
        value(repeated(|c| &c.reads)),
    );
    metrics.push(
        MetricName::DuplicateHypotheses,
        Content,
        value(repeated(|c| &c.claims)),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_difference_is_taken_between_numbers_of_one_kind_only() {
        let count = |value| Measure::Count { value };
        let ratio = |numerator, denominator| Measure::Ratio {
            numerator,
            denominator,
        };
        assert_eq!(
            count(5).delta_to(&count(2)),
            Some(MetricDelta::Count { by: -3 })
        );
        assert_eq!(
            ratio(1, 4).delta_to(&Measure::Ppm { value: 500_000 }),
            Some(MetricDelta::Ppm { by: 250_000 })
        );
        assert_eq!(count(1).delta_to(&ratio(1, 2)), None);
        assert_eq!(count(1).delta_to(&Measure::NotApplicable), None);
        assert_eq!(
            Measure::Unknown {
                reason: String::new()
            }
            .delta_to(&count(1)),
            None
        );
        assert_eq!(
            count(0).delta_to(&count(u64::MAX)),
            Some(MetricDelta::Count { by: i64::MAX })
        );
    }

    #[test]
    fn a_ratio_over_nothing_is_not_applicable_never_zero() {
        // Missing evidence is said, never read as a measurement.
        assert_eq!(Measure::ratio(0, 0), Measure::NotApplicable);
        assert_eq!(
            Measure::ratio(1, 2),
            Measure::Ratio {
                numerator: 1,
                denominator: 2
            }
        );
    }

    #[test]
    fn percentiles_are_by_nearest_rank() {
        let sorted: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&sorted, 50), Some(50));
        assert_eq!(percentile(&sorted, 95), Some(95));
        assert_eq!(percentile(&sorted, 99), Some(99));
        assert_eq!(percentile(&[7], 99), Some(7));
        assert_eq!(percentile(&[], 50), None);
    }

    fn child(
        parent: AgentId,
        reached: bool,
        searches: &[&str],
        reads: &[&str],
        claims: &[&str],
    ) -> ChildEvidence {
        let set = |items: &[&str]| items.iter().map(|i| (*i).to_owned()).collect();
        ChildEvidence {
            agent_id: None,
            parent: Some(parent),
            searches: set(searches),
            reads: set(reads),
            claims: set(claims),
            result_reached_parent: Some(reached),
        }
    }

    // Siblings repeating one search, reading one file or claiming one finding
    // are counted once per item, and only between siblings.
    #[test]
    fn duplicate_work_is_counted_between_siblings_only() {
        let world = oath_core::testing::DeterministicWorld::new(2);
        let (one, two): (AgentId, AgentId) = (world.next_id(), world.next_id());
        let evidence = MetricEvidence {
            children: vec![
                child(
                    one,
                    true,
                    &["inspect.search a"],
                    &["src/lib.rs", "README.md"],
                    &["add subtracts"],
                ),
                child(
                    one,
                    true,
                    &["inspect.search a"],
                    &["src/lib.rs"],
                    &["add subtracts"],
                ),
                child(
                    one,
                    true,
                    &["inspect.search a"],
                    &["src/main.rs"],
                    &["main is fine"],
                ),
                // Another parent's child repeats nothing of these.
                child(
                    two,
                    false,
                    &["inspect.search a"],
                    &["src/lib.rs"],
                    &["add subtracts"],
                ),
            ],
            ..MetricEvidence::default()
        };
        let mut metrics = RunMetrics::default();
        orchestration(&evidence, &mut metrics);
        assert_eq!(metrics.get(MetricName::Children), Some(&Measure::count(4)));
        assert_eq!(
            metrics.get(MetricName::DuplicateSearches),
            Some(&Measure::count(1))
        );
        assert_eq!(
            metrics.get(MetricName::OverlappingReads),
            Some(&Measure::count(1))
        );
        assert_eq!(
            metrics.get(MetricName::DuplicateHypotheses),
            Some(&Measure::count(1))
        );
        assert_eq!(
            metrics.get(MetricName::UnusedChildResults),
            Some(&Measure::count(1)),
            "the result that never reached its parent"
        );
    }

    #[test]
    fn a_relevant_memory_ranked_second_scores_below_one_ranked_first() {
        let mut case: EvalCase = serde_json::from_value(serde_json::json!({
            "format_version": 2, "id": "c", "version": 1, "category": "memory",
            "fixture": { "files": {} }, "setup": { "objective": "o" }, "prompt": "p",
            "model": { "kind": "SCRIPTED", "script": "{}" },
            "oracles": [{ "kind": "CRITICAL_CONTEXT_DELIVERED" }]
        }))
        .unwrap();
        case.relevant_memories = vec![crate::eval::RelevantMemory {
            key: "k".into(),
            grade: 1,
        }];
        let world = oath_core::testing::DeterministicWorld::new(1);
        let (wanted, other): (MemoryId, MemoryId) = (world.next_id(), world.next_id());
        let seeds = BTreeMap::from([(
            "k".to_owned(),
            SeedState {
                memory_id: wanted,
                r#type: MemoryType::Fact,
                present: true,
                current: true,
                superseded_by: None,
            },
        )]);
        let scored = |ranked: Vec<MemoryId>| {
            let evidence = MetricEvidence {
                recalls: vec![RecallEvidence {
                    queried: true,
                    ranked,
                    limit: 2,
                    failed_channels: 0,
                }],
                seeds: seeds.clone(),
                ..MetricEvidence::default()
            };
            let mut metrics = RunMetrics::default();
            retrieval(&case, &evidence, &mut metrics);
            metrics
        };
        let first = scored(vec![wanted, other]);
        let second = scored(vec![other, wanted]);
        assert_eq!(
            first.get(MetricName::MeanReciprocalRank),
            Some(&Measure::Ppm { value: 1_000_000 })
        );
        assert_eq!(
            second.get(MetricName::MeanReciprocalRank),
            Some(&Measure::Ppm { value: 500_000 })
        );
        assert_eq!(
            second.get(MetricName::RecallAtK),
            Some(&Measure::Ppm { value: 1_000_000 })
        );
        // 1 / log2(3) of the ideal gain.
        assert_eq!(
            second.get(MetricName::Ndcg),
            Some(&Measure::Ppm { value: 630_929 })
        );
    }

    #[test]
    fn a_content_metric_is_withheld_below_full() {
        let mut metrics = RunMetrics::default();
        metrics.push(MetricName::Turns, Basis::Metadata, Measure::count(2));
        metrics.push(
            MetricName::FormationRecall,
            Basis::Content,
            Measure::ratio(1, 1),
        );
        let seen = metrics.view(TraceVisibility::Safe);
        assert_eq!(seen.get(MetricName::Turns), Some(&Measure::count(2)));
        assert!(matches!(
            seen.get(MetricName::FormationRecall),
            Some(Measure::Unknown { .. })
        ));
        assert_eq!(metrics.view(TraceVisibility::Full), metrics);
    }
}
