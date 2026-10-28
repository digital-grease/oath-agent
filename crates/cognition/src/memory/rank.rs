//! Ranking recall candidates.
//!
//! A candidate is eligible by scope first, which the store's query already
//! enforces; here it is scored as a transparent weighted sum, each component
//! from 0 to 1 and every one recorded with the recall, less penalties.
//! Near-duplicates are suppressed after scoring.
//!
//! **Provisional, stays open.** The weights, penalties and recency's half-life
//! are the harness policy's ranking table
//! ([`oath_core::harness::RankingPolicy`]), whose built-in values are. They sum
//! to one so a total reads as a fraction, and they favour what matches the
//! query over what the memory is, because a recall answers a query. A measured
//! experiment may propose others, and a person promotes them. Historical
//! usefulness waits for the telemetry it is learned.

use serde::{Deserialize, Serialize};

use oath_core::authority::EvidenceAuthority;
use oath_core::event::RecallPath;
use oath_core::harness::{HarnessPolicy, RankingPolicy};
use oath_core::memory::{MemoryScope, MemoryType, ScopeKind, UnitInterval};
use oath_core::time::Timestamp;

/// How long an `OBSERVATION` stays fresh unverified: what was observed of a
/// running system goes stale fastest.
pub const OBSERVATION_FRESH_DAYS: f64 = 30.0;
/// How long a `FACT` stays fresh unverified. Decisions and preferences do not
/// go stale at all.
pub const FACT_FRESH_DAYS: f64 = 180.0;

/// The scored components, each from 0 to 1. Recorded with the recall.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Components {
    /// See [`oath_core::harness::RankingWeights::exact`].
    pub exact: f64,
    /// See [`oath_core::harness::RankingWeights::lexical`].
    pub lexical: f64,
    /// See [`oath_core::harness::RankingWeights::semantic`].
    pub semantic: f64,
    /// See [`oath_core::harness::RankingWeights::scope_proximity`].
    pub scope_proximity: f64,
    /// See [`oath_core::harness::RankingWeights::entity_overlap`].
    pub entity_overlap: f64,
    /// See [`oath_core::harness::RankingWeights::task_applicability`].
    pub task_applicability: f64,
    /// See [`oath_core::harness::RankingWeights::authority`].
    pub authority: f64,
    /// See [`oath_core::harness::RankingWeights::confidence`].
    pub confidence: f64,
    /// See [`oath_core::harness::RankingWeights::importance`].
    pub importance: f64,
    /// See [`oath_core::harness::RankingWeights::recency`].
    pub recency: f64,
}

/// The penalties applied. Recorded with the recall.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Penalties {
    /// See [`oath_core::harness::RankingPenalties::contradiction`].
    pub contradiction: f64,
    /// See [`oath_core::harness::RankingPenalties::stale`].
    pub stale: f64,
    /// See [`oath_core::harness::RankingPenalties::shadow`].
    pub shadow: f64,
    /// See [`oath_core::harness::RankingPenalties::not_current`].
    pub not_current: f64,
}

/// A candidate's score: its components, its penalties, and the total.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Score {
    /// Each component.
    pub components: Components,
    /// Each penalty.
    pub penalties: Penalties,
    /// The weighted sum less the penalties.
    pub total: f64,
}

/// Everything a candidate is scored on.
#[derive(Debug, Clone)]
pub struct Signals<'a> {
    /// The query names an identifier the candidate holds verbatim.
    pub exact: bool,
    /// Full-text relevance, normalized (see [`normalize_bm25`]).
    pub lexical: Option<f64>,
    /// Cosine similarity of query and candidate, in one embedding space.
    pub semantic: Option<f64>,
    /// Where the candidate applies.
    pub scope: &'a MemoryScope,
    /// The candidate is bound to the current task.
    pub bound_to_task: bool,
    /// Entities the query names.
    pub query_entities: &'a [String],
    /// Entities the candidate names.
    pub entities: &'a [String],
    /// What the candidate is.
    pub r#type: MemoryType,
    /// The establishing step's authority.
    pub authority: EvidenceAuthority,
    /// Computed confidence.
    pub confidence: UnitInterval,
    /// Expected usefulness.
    pub importance: UnitInterval,
    /// When it was last verified, or else established.
    pub verified_or_created: Timestamp,
    /// When it was last established, changed or recalled.
    pub touched: Timestamp,
    /// Current: active, unretracted, within its validity.
    pub current: bool,
    /// A shadow item rather than a memory.
    pub shadow: bool,
    /// Something current contradicts it.
    pub contradicted: bool,
}

/// Score a candidate for a recall on `path` at `now`, under the built-in
/// ranking.
#[must_use]
pub fn score(signals: &Signals<'_>, path: RecallPath, now: Timestamp) -> Score {
    score_with(signals, path, now, &HarnessPolicy::BUILTIN.ranking)
}

/// Score a candidate for a recall on `path` at `now`, under `ranking`.
#[must_use]
pub fn score_with(
    signals: &Signals<'_>,
    path: RecallPath,
    now: Timestamp,
    ranking: &RankingPolicy,
) -> Score {
    let (w, n) = (&ranking.weights, &ranking.penalties);
    let components = Components {
        exact: f64::from(u8::from(signals.exact)),
        lexical: signals.lexical.unwrap_or(0.0).clamp(0.0, 1.0),
        semantic: signals.semantic.unwrap_or(0.0).clamp(0.0, 1.0),
        scope_proximity: scope_proximity(signals.scope),
        entity_overlap: overlap(signals.query_entities, signals.entities),
        task_applicability: f64::from(u8::from(signals.bound_to_task)),
        authority: authority(signals.authority),
        confidence: signals.confidence.get(),
        importance: signals.importance.get(),
        recency: recency(signals.touched, now, ranking.recency_half_life_days),
    };
    let penalties = Penalties {
        contradiction: if signals.contradicted {
            n.contradiction.get()
        } else {
            0.0
        },
        stale: if is_stale(signals.r#type, signals.verified_or_created, now) {
            n.stale.get()
        } else {
            0.0
        },
        shadow: if signals.shadow { n.shadow.get() } else { 0.0 },
        // Ambient and proactive recall filter what is not current out
        // altogether; only explicit recall ranks it, lower.
        not_current: if !signals.current && path == RecallPath::Explicit {
            n.not_current.get()
        } else {
            0.0
        },
    };
    let c = components;
    let weighted = w.exact.get() * c.exact
        + w.lexical.get() * c.lexical
        + w.semantic.get() * c.semantic
        + w.scope_proximity.get() * c.scope_proximity
        + w.entity_overlap.get() * c.entity_overlap
        + w.task_applicability.get() * c.task_applicability
        + w.authority.get() * c.authority
        + w.confidence.get() * c.confidence
        + w.importance.get() * c.importance
        + w.recency.get() * c.recency;
    let p = penalties;
    Score {
        components,
        penalties,
        total: weighted - p.contradiction - p.stale - p.shadow - p.not_current,
    }
}

/// How close a scope is to the work in hand: bound to the task or the session
/// is closest, then the project, then the person, then everywhere. A scope is
/// as close as its narrowest binding.
#[must_use]
pub fn scope_proximity(scope: &MemoryScope) -> f64 {
    scope
        .bindings()
        .iter()
        .map(|b| match b.kind() {
            ScopeKind::Task | ScopeKind::Session => 1.0,
            ScopeKind::Project => 0.7,
            ScopeKind::User => 0.4,
            ScopeKind::Global => 0.2,
        })
        .fold(0.0, f64::max)
}

/// An authority's place in the baseline's ordering, from 0 for speculation to
/// 1 for the person's explicit statement.
#[must_use]
pub fn authority(authority: EvidenceAuthority) -> f64 {
    use EvidenceAuthority::*;
    let place = match authority {
        // **Provisional**: a remote agent's assertion weighs the least, as
        // speculation does.
        Speculation | ExternalAgentAssertion => 0,
        SubagentInference => 1,
        AgentInference => 2,
        MultiAgentInference => 3,
        ExternalSource => 4,
        AuthoritativeExternal => 5,
        RepositoryDirect => 6,
        TestReproduced => 7,
        ToolDirectObservation => 8,
        UserConfirmed => 9,
        UserExplicit => 10,
    };
    f64::from(place) / 10.0
}

/// The share of a candidate's entities the query names, compared ignoring case.
#[must_use]
pub fn overlap(query: &[String], entities: &[String]) -> f64 {
    if entities.is_empty() || query.is_empty() {
        return 0.0;
    }
    let shared = entities
        .iter()
        .filter(|e| query.iter().any(|q| q.eq_ignore_ascii_case(e)))
        .count();
    shared as f64 / entities.len() as f64
}

/// Halves every `half_life_days`; 1 for now or the future.
#[must_use]
pub fn recency(at: Timestamp, now: Timestamp, half_life_days: u32) -> f64 {
    0.5_f64.powf(days_between(at, now) / f64::from(half_life_days.max(1)))
}

/// Whether a memory of `kind` last verified, or established, at `at` has gone
/// stale by `now`.
#[must_use]
pub fn is_stale(kind: MemoryType, at: Timestamp, now: Timestamp) -> bool {
    let fresh = match kind {
        MemoryType::Observation => OBSERVATION_FRESH_DAYS,
        MemoryType::Fact => FACT_FRESH_DAYS,
        _ => return false,
    };
    days_between(at, now) > fresh
}

fn days_between(earlier: Timestamp, later: Timestamp) -> f64 {
    let nanos = (later.unix_nanos() - earlier.unix_nanos()).max(0);
    nanos as f64 / 86_400e9
}

/// Full-text ranks normalized to 0 to 1, best first being 1. SQLite's BM25 is
/// negative and lower is better, so each is its ratio to the best; a set with
/// no usable best gives every candidate 1.
#[must_use]
pub fn normalize_bm25(ranks: &[f64]) -> Vec<f64> {
    let best = ranks.iter().copied().fold(0.0_f64, f64::min);
    ranks
        .iter()
        .map(|r| {
            if best < 0.0 {
                (r / best).clamp(0.0, 1.0)
            } else {
                1.0
            }
        })
        .collect()
}

/// Cosine similarity of two vectors of one embedding space, clamped to 0 to
/// 1; `None` when their dimensions differ or either is zero.
#[must_use]
pub fn cosine(a: &[f32], b: &[f32]) -> Option<f64> {
    if a.len() != b.len() || a.is_empty() {
        return None;
    }
    let (mut dot, mut na, mut nb) = (0.0_f64, 0.0_f64, 0.0_f64);
    for (x, y) in a.iter().zip(b) {
        let (x, y) = (f64::from(*x), f64::from(*y));
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    (na > 0.0 && nb > 0.0).then(|| (dot / (na.sqrt() * nb.sqrt())).clamp(0.0, 1.0))
}

/// Whether `query` names, verbatim, an identifier `text` holds: a word of the
/// query that looks like an identifier, a path or a version rather than
/// prose, found in the text as a whole word. An exact identifier is matched
/// here, never by embedding.
#[must_use]
pub fn exact_match(query: &str, text: &str, entities: &[String]) -> bool {
    identifiers(query).any(|id| {
        entities.iter().any(|e| e == id)
            || text
                .match_indices(id)
                .any(|(at, _)| bounded(text, at, id.len()))
    })
}

/// The words of `query` that look like identifiers: they hold an underscore,
/// a dot between word characters, a slash, `::`, a digit beside a letter, or
/// an inner capital.
pub fn identifiers(query: &str) -> impl Iterator<Item = &str> {
    query
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '"' | '\'' | '`'))
        .map(|w| w.trim_end_matches(['.', '?', '!', ':']))
        .filter(|w| w.len() >= 3 && looks_like_identifier(w))
}

fn looks_like_identifier(word: &str) -> bool {
    let has_letter = word.chars().any(char::is_alphabetic);
    let has_digit = word.chars().any(|c| c.is_ascii_digit());
    let inner_capital =
        word.chars().skip(1).any(char::is_uppercase) && word.chars().any(char::is_lowercase);
    word.contains('_')
        || word.contains("::")
        || word.contains('/')
        || (word.contains('.') && has_letter && !word.ends_with('.'))
        || (has_letter && has_digit)
        || inner_capital
}

/// Whether the match at `at` stands as a whole word.
fn bounded(text: &str, at: usize, len: usize) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let before = text[..at].chars().next_back().is_none_or(|c| !word(c));
    let after = text[at + len..].chars().next().is_none_or(|c| !word(c));
    before && after
}

/// The share of distinct lower-cased words two texts have in common, of all
/// the distinct words they have between them.
#[must_use]
pub fn word_similarity(a: &str, b: &str) -> f64 {
    use std::collections::BTreeSet;
    let words = |s: &str| {
        s.split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect::<BTreeSet<_>>()
    };
    let (a, b) = (words(a), words(b));
    let union = a.union(&b).count();
    if union == 0 {
        return 1.0;
    }
    a.intersection(&b).count() as f64 / union as f64
}

/// How similar two texts must be to count as near-duplicates. **Provisional:**
/// high enough that a restatement with a word changed is suppressed and a
/// related but different claim is not.
pub const NEAR_DUPLICATE: f64 = 0.85;

/// The indices of `ranked` to keep, best first, dropping any whose text is a
/// near-duplicate of one already kept.
#[must_use]
pub fn suppress_near_duplicates(ranked: &[&str]) -> Vec<usize> {
    let mut kept: Vec<usize> = Vec::new();
    for (i, text) in ranked.iter().enumerate() {
        if kept
            .iter()
            .all(|&k| word_similarity(ranked[k], text) < NEAR_DUPLICATE)
        {
            kept.push(i);
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use oath_core::ids::{PrincipalId, TaskId, WorkspaceId};
    use oath_core::memory::ScopeBinding;
    use oath_core::testing::DeterministicWorld;

    use super::*;

    fn day(n: i64) -> Timestamp {
        Timestamp::from_unix_nanos(i128::from(n) * 86_400 * 1_000_000_000).unwrap()
    }

    fn signals<'a>(scope: &'a MemoryScope) -> Signals<'a> {
        Signals {
            exact: false,
            lexical: None,
            semantic: None,
            scope,
            bound_to_task: false,
            query_entities: &[],
            entities: &[],
            r#type: MemoryType::Decision,
            authority: EvidenceAuthority::UserExplicit,
            confidence: UnitInterval::ONE,
            importance: UnitInterval::ONE,
            verified_or_created: day(0),
            touched: day(0),
            current: true,
            shadow: false,
            contradicted: false,
        }
    }

    #[test]
    fn the_builtin_weights_sum_to_one() {
        let sum: f64 = HarnessPolicy::BUILTIN
            .ranking
            .weights
            .named()
            .iter()
            .map(|(_, w)| w.get())
            .sum();
        assert!((sum - 1.0).abs() < 1e-12, "{sum}");
    }

    // The ranking a recall uses is the policy's.
    #[test]
    fn a_ranking_policy_reweighs_the_components() {
        let scope = MemoryScope::global();
        let mut s = signals(&scope);
        s.lexical = Some(1.0);
        s.exact = false;
        let mut ranking = HarnessPolicy::BUILTIN.ranking;
        let builtin = score_with(&s, RecallPath::Proactive, day(0), &ranking).total;
        ranking.weights.lexical = oath_core::harness::Fraction::from_millionths(400_000).unwrap();
        ranking.weights.exact = oath_core::harness::Fraction::from_millionths(50_000).unwrap();
        let tuned = score_with(&s, RecallPath::Proactive, day(0), &ranking).total;
        assert!((tuned - builtin - 0.2).abs() < 1e-12, "{builtin} {tuned}");
    }

    // A shadow item ranks below the same memory established.
    #[test]
    fn shadow_and_contradiction_and_staleness_are_penalized() {
        let scope = MemoryScope::global();
        let base = score(&signals(&scope), RecallPath::Proactive, day(0)).total;

        let mut s = signals(&scope);
        s.shadow = true;
        assert!(
            (base
                - score(&s, RecallPath::Proactive, day(0)).total
                - HarnessPolicy::BUILTIN.ranking.penalties.shadow.get())
            .abs()
                < 1e-12
        );

        let mut s = signals(&scope);
        s.contradicted = true;
        assert!(score(&s, RecallPath::Proactive, day(0)).total < base);

        let mut s = signals(&scope);
        s.r#type = MemoryType::Observation;
        assert_eq!(
            score(&s, RecallPath::Proactive, day(31)).penalties.stale,
            HarnessPolicy::BUILTIN.ranking.penalties.stale.get()
        );
        assert_eq!(
            score(&s, RecallPath::Proactive, day(29)).penalties.stale,
            0.0
        );
        s.r#type = MemoryType::Decision;
        assert_eq!(
            score(&s, RecallPath::Proactive, day(3650)).penalties.stale,
            0.0
        );
    }

    // Not-current is penalized in explicit recall only, ambient and proactive
    // recall filtering it out before ranking.
    #[test]
    fn not_current_is_penalized_only_in_explicit_recall() {
        let scope = MemoryScope::global();
        let mut s = signals(&scope);
        s.current = false;
        assert_eq!(
            score(&s, RecallPath::Explicit, day(0))
                .penalties
                .not_current,
            HarnessPolicy::BUILTIN.ranking.penalties.not_current.get()
        );
        assert_eq!(
            score(&s, RecallPath::Proactive, day(0))
                .penalties
                .not_current,
            0.0
        );
    }

    #[test]
    fn the_narrowest_binding_decides_proximity() {
        let w = DeterministicWorld::new(4);
        let person: PrincipalId = w.next_id();
        let project: WorkspaceId = w.next_id();
        let task: TaskId = w.next_id();
        let user = MemoryScope::new([ScopeBinding::User(person)]).unwrap();
        let in_project =
            MemoryScope::new([ScopeBinding::User(person), ScopeBinding::Project(project)]).unwrap();
        let in_task =
            MemoryScope::new([ScopeBinding::Project(project), ScopeBinding::Task(task)]).unwrap();
        assert!(scope_proximity(&MemoryScope::global()) < scope_proximity(&user));
        assert!(scope_proximity(&user) < scope_proximity(&in_project));
        assert!(scope_proximity(&in_project) < scope_proximity(&in_task));
    }

    #[test]
    fn recency_halves_every_half_life() {
        assert!((recency(day(0), day(0), 30) - 1.0).abs() < 1e-12);
        assert!((recency(day(0), day(30), 30) - 0.5).abs() < 1e-12);
        assert!((recency(day(10), day(0), 30) - 1.0).abs() < 1e-12);
        assert!((recency(day(0), day(60), 60) - 0.5).abs() < 1e-12);
    }

    #[test]
    fn bm25_normalizes_against_the_best() {
        assert_eq!(normalize_bm25(&[-4.0, -2.0, -1.0]), vec![1.0, 0.5, 0.25]);
        assert_eq!(normalize_bm25(&[0.0]), vec![1.0]);
        assert!(normalize_bm25(&[]).is_empty());
    }

    #[test]
    fn cosine_compares_only_vectors_of_one_dimension() {
        assert_eq!(cosine(&[1.0, 0.0], &[1.0, 0.0]), Some(1.0));
        assert_eq!(cosine(&[1.0, 0.0], &[0.0, 1.0]), Some(0.0));
        assert_eq!(cosine(&[1.0, 0.0], &[-1.0, 0.0]), Some(0.0));
        assert_eq!(cosine(&[1.0], &[1.0, 0.0]), None);
        assert_eq!(cosine(&[0.0, 0.0], &[1.0, 0.0]), None);
    }

    // Identifiers are matched exactly, as whole words.
    #[test]
    fn exact_match_finds_identifiers_as_whole_words() {
        let text = "busy_timeout is set in crates/store/src/db.rs to 5000";
        assert!(exact_match("what sets busy_timeout?", text, &[]));
        assert!(exact_match("look at crates/store/src/db.rs", text, &[]));
        assert!(!exact_match("what is busy_time?", text, &[]));
        assert!(!exact_match("what sets the timeout", text, &[]));
        assert!(exact_match(
            "the ContextManifest record",
            "x",
            &["ContextManifest".into()]
        ));
        assert!(exact_match(
            "on tokio::spawn",
            "never call tokio::spawn here",
            &[]
        ));
        assert!(!exact_match("é_x?", "ünïcödé", &[]));
    }

    #[test]
    fn near_duplicates_are_suppressed_after_ranking() {
        let ranked = [
            "Use SQLite WAL mode for the store",
            "use sqlite WAL mode for the store!",
            "Deploys go out on Tuesdays",
        ];
        assert_eq!(suppress_near_duplicates(&ranked), vec![0, 2]);
    }

    #[test]
    fn entity_overlap_is_the_share_named() {
        let entities = vec!["sqlite".to_owned(), "ledger".to_owned()];
        assert_eq!(overlap(&["SQLite".to_owned()], &entities), 0.5);
        assert_eq!(overlap(&[], &entities), 0.0);
    }
}
