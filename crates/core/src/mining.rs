//! Production trace mining's records.
//!
//! The daemon runs the mining queries over the metadata of the person's
//! sessions once a day: identities, statuses, kinds, counts and times, never
//! content. What a query finds is a [`MiningFindingEntry`], kept in the
//! evaluation store, never in the operational one. A query whose findings recur
//! is drafted into a case, a [`CaseDraftEntry`], by the eval agent or, without
//! one, from the query alone; the person accepts or rejects each draft, a
//! [`DraftDecisionEntry`], and content enters a case only then.

use serde::{Deserialize, Serialize};

use crate::ids::PrincipalId;
use crate::time::Timestamp;

/// A mining query. Closed: seven, then four duplicate-work signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MiningQuery {
    /// One task read the same file more than five times.
    RepeatedFileRead,
    /// One turn's tool calls failed three times or more.
    RepeatedToolErrors,
    /// A memory recalled in a session was later contradicted, superseded or
    /// retracted.
    RecalledThenContradicted,
    /// Tool output was more than half of a compiled context.
    ToolOutputDominatesContext,
    /// One parent left three or more of its children's results unused.
    UnusedChildResults,
    /// One turn's route changed more than twice.
    RouteChanges,
    /// One session asked for the same denied capability more than once.
    RepeatedDenial,
    /// Two siblings ran the same search.
    SiblingSameSearch,
    /// Two siblings read the same files.
    SiblingSameFiles,
    /// Two siblings claimed the same finding.
    SiblingSameHypothesis,
    /// A child's result never reached its parent.
    ChildResultUnused,
}

impl MiningQuery {
    /// Every query, in order.
    pub const ALL: [Self; 11] = [
        Self::RepeatedFileRead,
        Self::RepeatedToolErrors,
        Self::RecalledThenContradicted,
        Self::ToolOutputDominatesContext,
        Self::UnusedChildResults,
        Self::RouteChanges,
        Self::RepeatedDenial,
        Self::SiblingSameSearch,
        Self::SiblingSameFiles,
        Self::SiblingSameHypothesis,
        Self::ChildResultUnused,
    ];

    /// How many it takes for one subject to be a finding.
    ///
    /// **Provisional** where a query's definition gives no number: two
    /// siblings sharing three files, so a shared manifest or a shared entry
    /// point is not a finding by itself; and any one shared search, claim or
    /// unused result, since those are already the duplicate.
    #[must_use]
    pub const fn threshold(self) -> u32 {
        match self {
            // "more than five times"
            Self::RepeatedFileRead => 6,
            // ">= 3"
            Self::RepeatedToolErrors | Self::UnusedChildResults | Self::RouteChanges => 3,
            // "repeated"
            Self::RepeatedDenial => 2,
            // More than half, in percent of the context's tokens.
            Self::ToolOutputDominatesContext => 51,
            Self::SiblingSameFiles => 3,
            Self::RecalledThenContradicted
            | Self::SiblingSameSearch
            | Self::SiblingSameHypothesis
            | Self::ChildResultUnused => 1,
        }
    }

    /// What it looks for, as a person reads it.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::RepeatedFileRead => "a task read the same file more than five times",
            Self::RepeatedToolErrors => "a turn's tool calls failed three times or more",
            Self::RecalledThenContradicted => "a recalled memory was later contradicted",
            Self::ToolOutputDominatesContext => "tool output was more than half of a context",
            Self::UnusedChildResults => "a parent left three or more child results unused",
            Self::RouteChanges => "a turn's route changed more than twice",
            Self::RepeatedDenial => "the same denied capability was asked for again",
            Self::SiblingSameSearch => "two siblings ran the same search",
            Self::SiblingSameFiles => "two siblings read the same files",
            Self::SiblingSameHypothesis => "two siblings claimed the same finding",
            Self::ChildResultUnused => "a child's result never reached its parent",
        }
    }
}

/// One daily pass of the mining queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiningRunEntry {
    /// Its identity, `mining-run_<digest>` of when it began and the pass
    /// before it.
    pub mining_run_id: String,
    /// When it began.
    pub started_at: Timestamp,
    /// When it finished.
    pub completed_at: Timestamp,
    /// The last event it read, by its position in the person's ledger: the
    /// next pass reads the sessions that recorded anything after it.
    pub watermark: u64,
    /// Sessions it read.
    pub sessions: u32,
    /// Findings it recorded that no earlier pass had.
    pub findings: u32,
}

/// What a mining query found in one session: a subject, never named, past the
/// query's threshold. Its identity is a digest of the query, the session and
/// the subject, so a later pass finds it again rather than recording it twice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiningFindingEntry {
    /// Its identity, `mining-finding_<digest>`.
    pub finding_id: String,
    /// The pass that first recorded it.
    pub mining_run_id: String,
    /// The query.
    pub query: MiningQuery,
    /// The session it was found in.
    pub session_id: String,
    /// How many it counted.
    pub count: u32,
    /// The query's threshold when it was found.
    pub threshold: u32,
    /// The day, in UTC, of the event that crossed the threshold.
    pub day: String,
    /// The events it rests on, at most [`MAX_FINDING_EVENTS`].
    pub event_ids: Vec<String>,
    /// When it was recorded.
    pub recorded_at: Timestamp,
}

/// The most events a finding names. **Provisional**: enough to find every
/// step of a pattern a person would read, and a bound on a row.
pub const MAX_FINDING_EVENTS: usize = 32;

/// Who drafted a case. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DraftAuthor {
    /// The eval agent, `evaluator@1`.
    EvalAgent,
    /// The host, from the query alone, with no model to ask.
    Skeleton,
}

/// A draft case waiting for the person: what recurred, and where, by reference.
/// It holds no content: the case is filled from the references only when the
/// person accepts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseDraftEntry {
    /// Its identity, `case-draft_<digest>`.
    pub draft_id: String,
    /// The query whose findings recurred.
    pub query: MiningQuery,
    /// The findings it was drafted from.
    pub finding_ids: Vec<String>,
    /// Who drafted it.
    pub author: DraftAuthor,
    /// What drafting it cost, in micro-units: zero for a skeleton and on a
    /// free deployment. The evaluation budget sums the spending ledger
    /// (`crate::eval::EvaluationSpendEntry`), where the run is entered too.
    pub spent_micros: u64,
    /// When.
    pub created_at: Timestamp,
}

/// A person's decision on a draft. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DraftDecision {
    /// Made a case, filled from its references.
    Accepted,
    /// Set aside.
    Rejected,
}

/// A person's decision on a draft, once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftDecisionEntry {
    /// The draft.
    pub draft_id: String,
    /// Accepted or rejected.
    pub decision: DraftDecision,
    /// The case it became, when accepted.
    pub case_id: Option<String>,
    /// That case's version.
    pub case_version: Option<u32>,
    /// Who decided.
    pub decided_by: PrincipalId,
    /// When.
    pub decided_at: Timestamp,
}

/// What the evaluation store removed of one session: its mining findings
/// and the drafts made from them, as its deletion or `oath eval forget
/// --session` removes them. Counts only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationForgotten {
    /// Findings removed.
    pub findings: u64,
    /// Drafts made from its findings alone, removed with the person's
    /// decision on them.
    pub drafts_removed: u64,
    /// Drafts whose other findings remain, which keep them and lose its.
    pub drafts_kept: u64,
    /// Cases the person accepted from a removed draft, kept: a case is the
    /// person's, holding what they accepted into it.
    pub cases_kept: u64,
    /// Mining labs removed: each eval agent's store that read its findings.
    pub labs_removed: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_query_has_a_threshold_and_a_description() {
        for query in MiningQuery::ALL {
            assert!(query.threshold() >= 1);
            assert!(!query.describe().is_empty());
        }
        let names: std::collections::BTreeSet<_> = MiningQuery::ALL.iter().collect();
        assert_eq!(names.len(), 11);
    }
}
