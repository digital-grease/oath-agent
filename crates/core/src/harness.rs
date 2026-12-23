//! The harness's tunable policy: the provisional numbers a measured
//! experiment may choose between.
//!
//! [`HarnessPolicy`] gathers them into one typed record of four tables, each
//! a closed set of named fields with bounds:
//!
//! - [`RankingPolicy`]: how recall ranks candidates already filtered by scope
//!   and authority;
//! - [`RecallPolicy`]: whether and when recall is requested, and how much it
//!   may show;
//! - [`ContextPolicy`]: the context compiler's discretionary budget and how
//!   much of the recent past it keeps at full fidelity;
//! - [`ToolPolicy`]: how many discovered, authorized tools are presented, and
//!   in what order.
//!
//! Nothing here settles a number for good: the numbers gain a measured way to
//! be chosen, and every one stays provisional. The built-in policy,
//! [`HarnessPolicy::BUILTIN`], is the numbers the code used before the policy
//! existed, so a host with no `harness.toml` behaves as it did.
//!
//! What stays outside the policy is what is authoritative: scope filtering,
//! provenance, priority and constraint preservation, freshness, the capability
//! broker, the sandbox and the output reserve. Bounds keep a value from
//! reaching into them: no ranking penalty can be removed outright, and ambient
//! recall always shows the person's standing constraints.
//!
//! A value outside its bounds is refused, so a proposal that names one fails
//! closed. This crate hashes nothing: the host computes a policy's digest.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::eval::VariantSurface;

/// Millionths in one.
pub const MILLION: u32 = 1_000_000;

/// The most results an extension search may return under any policy: the
/// catalog's own ceiling, which a policy chooses within.
pub const MAX_SEARCH_RESULTS: u32 = 8;

/// A fraction from 0 to 1, kept in millionths so a policy compares, hashes
/// and digests exactly. Written as a decimal, `0.25`, and refused when it is
/// out of range or more precise than a millionth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fraction(u32);

impl Fraction {
    /// Nothing.
    pub const ZERO: Self = Self(0);
    /// All of it.
    pub const ONE: Self = Self(MILLION);

    /// A fraction of `millionths`, if it is at most one.
    #[must_use]
    pub const fn from_millionths(millionths: u32) -> Option<Self> {
        if millionths <= MILLION {
            Some(Self(millionths))
        } else {
            None
        }
    }

    /// As [`Self::from_millionths`], for constants.
    ///
    /// # Panics
    ///
    /// At compile time, for a value over one.
    #[must_use]
    pub const fn millionths_const(millionths: u32) -> Self {
        assert!(millionths <= MILLION, "a fraction is at most one");
        Self(millionths)
    }

    /// The fraction `value` writes, if it is from 0 to 1 and exact to a
    /// millionth.
    ///
    /// # Errors
    ///
    /// Says which it is not.
    pub fn from_decimal(value: f64) -> Result<Self, String> {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return Err(format!("{value} is not a fraction from 0 to 1"));
        }
        let scaled = value * f64::from(MILLION);
        let rounded = scaled.round();
        if (scaled - rounded).abs() > 1e-3 {
            return Err(format!("{value} is more precise than a millionth"));
        }
        // In range and whole, so the conversion is exact.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(Self(rounded as u32))
    }

    /// Its millionths.
    #[must_use]
    pub const fn millionths(self) -> u32 {
        self.0
    }

    /// Its value.
    #[must_use]
    pub fn get(self) -> f64 {
        f64::from(self.0) / f64::from(MILLION)
    }

    /// `of` scaled by this fraction, rounded down.
    #[must_use]
    pub fn of(self, of: u64) -> u64 {
        let scaled = u128::from(of) * u128::from(self.0) / u128::from(MILLION);
        u64::try_from(scaled).unwrap_or(u64::MAX)
    }
}

impl std::fmt::Display for Fraction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get())
    }
}

impl Serialize for Fraction {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_f64(self.get())
    }
}

impl<'de> Deserialize<'de> for Fraction {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Fraction;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a fraction from 0 to 1")
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Fraction, E> {
                Fraction::from_decimal(v).map_err(E::custom)
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Fraction, E> {
                match v {
                    0 => Ok(Fraction::ZERO),
                    1 => Ok(Fraction::ONE),
                    _ => Err(E::custom(format!("{v} is not a fraction from 0 to 1"))),
                }
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Fraction, E> {
                self.visit_i64(i64::try_from(v).unwrap_or(i64::MAX))
            }
        }
        d.deserialize_any(Visitor)
    }
}

/// The policy's four tables. Closed: each is one surface an experiment may
/// change alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyTable {
    /// [`RankingPolicy`], `[ranking]`.
    MemoryRanking,
    /// [`RecallPolicy`], `[recall]`.
    RecallRequests,
    /// [`ContextPolicy`], `[context]`.
    ContextBudget,
    /// [`ToolPolicy`], `[tools]`.
    ToolPresentation,
}

impl PolicyTable {
    /// Every table, in order.
    pub const ALL: [Self; 4] = [
        Self::MemoryRanking,
        Self::RecallRequests,
        Self::ContextBudget,
        Self::ToolPresentation,
    ];

    /// The variant surface an experiment changing this table declares.
    #[must_use]
    pub const fn surface(self) -> VariantSurface {
        match self {
            Self::MemoryRanking => VariantSurface::MemoryRanking,
            Self::RecallRequests => VariantSurface::RecallRequests,
            Self::ContextBudget => VariantSurface::ContextBudget,
            Self::ToolPresentation => VariantSurface::ToolPresentation,
        }
    }

    /// The table `surface` changes, if it is one.
    #[must_use]
    pub const fn of(surface: VariantSurface) -> Option<Self> {
        match surface {
            VariantSurface::MemoryRanking => Some(Self::MemoryRanking),
            VariantSurface::RecallRequests => Some(Self::RecallRequests),
            VariantSurface::ContextBudget => Some(Self::ContextBudget),
            VariantSurface::ToolPresentation => Some(Self::ToolPresentation),
            _ => None,
        }
    }

    /// Its name in `harness.toml`.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::MemoryRanking => "ranking",
            Self::RecallRequests => "recall",
            Self::ContextBudget => "context",
            Self::ToolPresentation => "tools",
        }
    }
}

/// How recall ranks a candidate: a weighted sum of components, each from 0
/// to 1, less penalties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RankingPolicy {
    /// The weight of each component. They sum to one, so a total reads as a
    /// fraction.
    pub weights: RankingWeights,
    /// The size of each penalty.
    pub penalties: RankingPenalties,
    /// The half-life of recency, in days.
    pub recency_half_life_days: u32,
}

/// The weight of each ranking component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RankingWeights {
    /// The query names an identifier the memory holds verbatim.
    pub exact: Fraction,
    /// Full-text relevance.
    pub lexical: Fraction,
    /// Embedding similarity.
    pub semantic: Fraction,
    /// How close the memory's scope is to the work in hand.
    pub scope_proximity: Fraction,
    /// Entities shared with the query.
    pub entity_overlap: Fraction,
    /// Bound to the current task.
    pub task_applicability: Fraction,
    /// The establishing step's authority.
    pub authority: Fraction,
    /// Computed confidence.
    pub confidence: Fraction,
    /// Expected usefulness.
    pub importance: Fraction,
    /// How recently it was established or touched.
    pub recency: Fraction,
}

impl RankingWeights {
    /// Every weight, named as in `harness.toml`.
    #[must_use]
    pub const fn named(&self) -> [(&'static str, Fraction); 10] {
        [
            ("exact", self.exact),
            ("lexical", self.lexical),
            ("semantic", self.semantic),
            ("scope_proximity", self.scope_proximity),
            ("entity_overlap", self.entity_overlap),
            ("task_applicability", self.task_applicability),
            ("authority", self.authority),
            ("confidence", self.confidence),
            ("importance", self.importance),
            ("recency", self.recency),
        ]
    }
}

/// The size of each ranking penalty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RankingPenalties {
    /// An active contradiction.
    pub contradiction: Fraction,
    /// Not verified for longer than its type stays fresh.
    pub stale: Fraction,
    /// A shadow item.
    pub shadow: Fraction,
    /// Superseded, retracted or expired, in explicit recall.
    pub not_current: Fraction,
}

impl RankingPenalties {
    /// Every penalty, named as in `harness.toml`.
    #[must_use]
    pub const fn named(&self) -> [(&'static str, Fraction); 4] {
        [
            ("contradiction", self.contradiction),
            ("stale", self.stale),
            ("shadow", self.shadow),
            ("not_current", self.not_current),
        ]
    }
}

/// When proactive recall runs. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProactiveRecall {
    /// Before a model call whenever the situation's query changed: the
    /// person's message, the task's objective and constraints, the files in
    /// hand.
    WhenQueryChanges,
    /// Before a turn's first model call only.
    OncePerTurn,
    /// Never: ambient recall and the memory tools remain.
    Never,
}

/// Whether and when recall is requested, and how much it may show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecallPolicy {
    /// When proactive recall runs.
    pub proactive: ProactiveRecall,
    /// The most memories ambient recall shows. At least four, so the
    /// person's standing constraints and preferences are always in view.
    pub ambient_limit: u32,
    /// The most memories proactive recall shows.
    pub proactive_limit: u32,
    /// The most tokens proactive recall spends.
    pub proactive_tokens: u32,
    /// How similar a memory must be to the query to be a candidate on that
    /// alone.
    pub semantic_floor: Fraction,
}

/// The context compiler's discretionary budget, and how much of the recent
/// past it keeps whole.
///
/// The compiler itself has no fidelity threshold: it reduces a fragment's
/// fidelity only when its fuller rendering does not fit. What decides what
/// stays at full fidelity, rather than reaching the model through a checkpoint,
/// is the transcript tail's length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextPolicy {
    /// The most the optional fragments, P3 to P6, may cost.
    pub optional_cap_tokens: u32,
    /// The most of the input budget the optional fragments may cost.
    pub optional_share: Fraction,
    /// How many prior messages the transcript tail carries; a compacted
    /// context's carries a quarter of it.
    pub transcript_tail_messages: u32,
}

/// The order selected tools are presented in. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SelectedToolOrder {
    /// The most recently used first, as the least recently used is the one
    /// a new selection drops.
    MostRecentlyUsedFirst,
    /// The first selected first.
    FirstSelectedFirst,
}

/// How discovered, authorized tools are presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    /// The most selected tools offered at once.
    pub max_selected_tools: u32,
    /// How many results a search returns when the agent asks for no number,
    /// and the most it may ask for.
    pub search_results: u32,
    /// The order selected tools are presented in.
    pub selected_order: SelectedToolOrder,
}

/// The harness's tunable policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessPolicy {
    /// Its version: [`HarnessPolicy::BUILTIN`]'s is 1, and a file's is above
    /// the policy beneath it.
    pub version: u32,
    /// [`PolicyTable::MemoryRanking`].
    pub ranking: RankingPolicy,
    /// [`PolicyTable::RecallRequests`].
    pub recall: RecallPolicy,
    /// [`PolicyTable::ContextBudget`].
    pub context: ContextPolicy,
    /// [`PolicyTable::ToolPresentation`].
    pub tools: ToolPolicy,
}

const fn f(millionths: u32) -> Fraction {
    Fraction::millionths_const(millionths)
}

impl HarnessPolicy {
    /// The built-in policy: the numbers the harness used before the policy
    /// existed, each provisional where it was set and for the reason given
    /// there.
    pub const BUILTIN: Self = Self {
        version: 1,
        ranking: RankingPolicy {
            // Favour what matches the query over what the memory is,
            // because a recall answers a query.
            weights: RankingWeights {
                exact: f(250_000),
                lexical: f(200_000),
                semantic: f(150_000),
                scope_proximity: f(100_000),
                entity_overlap: f(50_000),
                task_applicability: f(50_000),
                authority: f(80_000),
                confidence: f(40_000),
                importance: f(40_000),
                recency: f(40_000),
            },
            penalties: RankingPenalties {
                contradiction: f(200_000),
                stale: f(100_000),
                shadow: f(200_000),
                not_current: f(500_000),
            },
            recency_half_life_days: 30,
        },
        recall: RecallPolicy {
            proactive: ProactiveRecall::WhenQueryChanges,
            // A handful of standing facts, not a briefing.
            ambient_limit: 8,
            proactive_limit: 5,
            // A little of a context window, so recall informs and never
            // crowds out.
            proactive_tokens: 1_200,
            // For the pinned model a related memory scores about 0.7 and an
            // unrelated one about 0.45.
            semantic_floor: f(600_000),
        },
        context: ContextPolicy {
            // A working set of files, observations and memories with room
            // left over, while a large window is not filled merely because
            // it exists.
            optional_cap_tokens: 24_000,
            // A small window keeps half of itself for what is mandatory.
            optional_share: f(500_000),
            // A few rounds of conversation.
            transcript_tail_messages: 20,
        },
        tools: ToolPolicy {
            // A task uses a handful of tools.
            max_selected_tools: 16,
            search_results: MAX_SEARCH_RESULTS,
            selected_order: SelectedToolOrder::MostRecentlyUsedFirst,
        },
    };

    /// Every field with its value and bounds, in the order `harness.toml`
    /// writes them.
    ///
    /// Three bounds keep a value from reaching what stays authoritative: a
    /// penalty may not be removed, ambient recall shows at least four memories,
    /// and a search returns at most the catalog's own eight. Every other bound
    /// is **provisional**: wide enough for an experiment to explore and narrow
    /// enough that no value is absurd, a recency half-life of a day to ten
    /// years, up to 32 ambient and 20 proactive memories, 100 to 8,000 tokens
    /// of proactive recall, an optional cap of 1,000 to 200,000 tokens and a
    /// share of a tenth to nine tenths, a tail of 4 to 100 messages, and up to
    /// 32 selected tools.
    #[must_use]
    pub fn fields(&self) -> Vec<PolicyField> {
        let mut out = Vec::new();
        let r = &self.ranking;
        for (name, value) in r.weights.named() {
            out.push(PolicyField::fraction(
                PolicyTable::MemoryRanking,
                format!("weights.{name}"),
                value,
                Fraction::ZERO,
                Fraction::ONE,
            ));
        }
        for (name, value) in r.penalties.named() {
            // A penalty may be made smaller or larger, never removed: that
            // a contradicted, stale, shadow or superseded candidate ranks
            // lower is the ranking's statement, not a tuning.
            out.push(PolicyField::fraction(
                PolicyTable::MemoryRanking,
                format!("penalties.{name}"),
                value,
                f(10_000),
                Fraction::ONE,
            ));
        }
        out.push(PolicyField::count(
            PolicyTable::MemoryRanking,
            "recency_half_life_days",
            r.recency_half_life_days,
            1,
            3_650,
        ));
        let c = &self.recall;
        out.push(PolicyField::choice(
            PolicyTable::RecallRequests,
            "proactive",
            screaming(&c.proactive),
            &["WHEN_QUERY_CHANGES", "ONCE_PER_TURN", "NEVER"],
        ));
        out.push(PolicyField::count(
            PolicyTable::RecallRequests,
            "ambient_limit",
            c.ambient_limit,
            4,
            32,
        ));
        out.push(PolicyField::count(
            PolicyTable::RecallRequests,
            "proactive_limit",
            c.proactive_limit,
            1,
            20,
        ));
        out.push(PolicyField::count(
            PolicyTable::RecallRequests,
            "proactive_tokens",
            c.proactive_tokens,
            100,
            8_000,
        ));
        out.push(PolicyField::fraction(
            PolicyTable::RecallRequests,
            "semantic_floor".to_owned(),
            c.semantic_floor,
            Fraction::ZERO,
            Fraction::ONE,
        ));
        let x = &self.context;
        out.push(PolicyField::count(
            PolicyTable::ContextBudget,
            "optional_cap_tokens",
            x.optional_cap_tokens,
            1_000,
            200_000,
        ));
        out.push(PolicyField::fraction(
            PolicyTable::ContextBudget,
            "optional_share".to_owned(),
            x.optional_share,
            f(100_000),
            f(900_000),
        ));
        out.push(PolicyField::count(
            PolicyTable::ContextBudget,
            "transcript_tail_messages",
            x.transcript_tail_messages,
            4,
            100,
        ));
        let t = &self.tools;
        out.push(PolicyField::count(
            PolicyTable::ToolPresentation,
            "max_selected_tools",
            t.max_selected_tools,
            1,
            32,
        ));
        out.push(PolicyField::count(
            PolicyTable::ToolPresentation,
            "search_results",
            t.search_results,
            1,
            MAX_SEARCH_RESULTS,
        ));
        out.push(PolicyField::choice(
            PolicyTable::ToolPresentation,
            "selected_order",
            screaming(&t.selected_order),
            &["MOST_RECENTLY_USED_FIRST", "FIRST_SELECTED_FIRST"],
        ));
        out
    }

    /// Whether every field is within its bounds, and the ranking weights sum
    /// to one.
    ///
    /// # Errors
    ///
    /// Every field that is not, naming its table, its field and its bounds.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut problems: Vec<String> = self
            .fields()
            .iter()
            .filter_map(PolicyField::problem)
            .collect();
        if self.version == 0 {
            problems.push("version: from 1".to_owned());
        }
        let sum: u64 = self
            .ranking
            .weights
            .named()
            .iter()
            .map(|(_, w)| u64::from(w.millionths()))
            .sum();
        if sum != u64::from(MILLION) {
            problems.push(format!(
                "ranking.weights: they sum to {}, and must sum to 1",
                f64::from(u32::try_from(sum).unwrap_or(u32::MAX)) / f64::from(MILLION)
            ));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems)
        }
    }

    /// Whether `table` is the same in both policies.
    #[must_use]
    pub fn same_table(&self, other: &Self, table: PolicyTable) -> bool {
        match table {
            PolicyTable::MemoryRanking => self.ranking == other.ranking,
            PolicyTable::RecallRequests => self.recall == other.recall,
            PolicyTable::ContextBudget => self.context == other.context,
            PolicyTable::ToolPresentation => self.tools == other.tools,
        }
    }

    /// This policy with `table` taken from `from`.
    #[must_use]
    pub const fn with_table(mut self, from: &Self, table: PolicyTable) -> Self {
        match table {
            PolicyTable::MemoryRanking => self.ranking = from.ranking,
            PolicyTable::RecallRequests => self.recall = from.recall,
            PolicyTable::ContextBudget => self.context = from.context,
            PolicyTable::ToolPresentation => self.tools = from.tools,
        }
        self
    }

    /// The tables in which the two policies differ.
    #[must_use]
    pub fn differences(&self, other: &Self) -> Vec<PolicyTable> {
        PolicyTable::ALL
            .into_iter()
            .filter(|t| !self.same_table(other, *t))
            .collect()
    }

    /// `table` as a stable textual value, for comparing variants.
    #[must_use]
    pub fn table_text(&self, table: PolicyTable) -> String {
        let value = match table {
            PolicyTable::MemoryRanking => serde_json::to_string(&self.ranking),
            PolicyTable::RecallRequests => serde_json::to_string(&self.recall),
            PolicyTable::ContextBudget => serde_json::to_string(&self.context),
            PolicyTable::ToolPresentation => serde_json::to_string(&self.tools),
        };
        value.unwrap_or_default()
    }
}

impl Default for HarnessPolicy {
    fn default() -> Self {
        Self::BUILTIN
    }
}

fn screaming<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// One field of the policy, with its value and bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyField {
    /// Its table.
    pub table: PolicyTable,
    /// Its name within the table, as `harness.toml` writes it.
    pub name: String,
    /// Its value.
    pub value: FieldValue,
    /// What it may be.
    pub bounds: FieldBounds,
}

/// A field's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    /// A fraction.
    Fraction(Fraction),
    /// A count.
    Count(u32),
    /// One of a closed list.
    Choice(String),
}

/// What a field may be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldBounds {
    /// A fraction from `min` to `max`.
    Fraction {
        /// The least.
        min: Fraction,
        /// The most.
        max: Fraction,
    },
    /// A count from `min` to `max`.
    Count {
        /// The least.
        min: u32,
        /// The most.
        max: u32,
    },
    /// One of these.
    Choice(&'static [&'static str]),
}

impl PolicyField {
    fn fraction(
        table: PolicyTable,
        name: String,
        value: Fraction,
        min: Fraction,
        max: Fraction,
    ) -> Self {
        Self {
            table,
            name,
            value: FieldValue::Fraction(value),
            bounds: FieldBounds::Fraction { min, max },
        }
    }

    fn count(table: PolicyTable, name: &str, value: u32, min: u32, max: u32) -> Self {
        Self {
            table,
            name: name.to_owned(),
            value: FieldValue::Count(value),
            bounds: FieldBounds::Count { min, max },
        }
    }

    fn choice(
        table: PolicyTable,
        name: &str,
        value: String,
        choices: &'static [&'static str],
    ) -> Self {
        Self {
            table,
            name: name.to_owned(),
            value: FieldValue::Choice(value),
            bounds: FieldBounds::Choice(choices),
        }
    }

    /// Its bounds as a person reads them.
    #[must_use]
    pub fn bounds_text(&self) -> String {
        match &self.bounds {
            FieldBounds::Fraction { min, max } => format!("{min} to {max}"),
            FieldBounds::Count { min, max } => format!("{min} to {max}"),
            FieldBounds::Choice(choices) => choices.join(" | "),
        }
    }

    /// Its value as a person reads it.
    #[must_use]
    pub fn value_text(&self) -> String {
        match &self.value {
            FieldValue::Fraction(v) => v.to_string(),
            FieldValue::Count(v) => v.to_string(),
            FieldValue::Choice(v) => v.clone(),
        }
    }

    /// Why it is out of bounds, if it is.
    fn problem(&self) -> Option<String> {
        let within = match (&self.value, &self.bounds) {
            (FieldValue::Fraction(v), FieldBounds::Fraction { min, max }) => v >= min && v <= max,
            (FieldValue::Count(v), FieldBounds::Count { min, max }) => v >= min && v <= max,
            (FieldValue::Choice(v), FieldBounds::Choice(choices)) => choices.contains(&v.as_str()),
            _ => false,
        };
        (!within).then(|| {
            format!(
                "{}.{}: {} is outside {}",
                self.table.key(),
                self.name,
                self.value_text(),
                self.bounds_text()
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_builtin_policy_is_within_its_own_bounds() {
        assert_eq!(HarnessPolicy::BUILTIN.validate(), Ok(()));
    }

    // A value outside its bounds is refused, so invalid output fails closed.
    #[test]
    fn a_value_outside_its_bounds_is_refused_naming_the_field() {
        let mut policy = HarnessPolicy::BUILTIN;
        policy.recall.ambient_limit = 0;
        policy.ranking.penalties.shadow = Fraction::ZERO;
        policy.tools.search_results = MAX_SEARCH_RESULTS + 1;
        let problems = policy.validate().unwrap_err();
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(
            problems[0].starts_with("ranking.penalties.shadow"),
            "{problems:?}"
        );
        assert!(
            problems[1].starts_with("recall.ambient_limit"),
            "{problems:?}"
        );
        assert!(
            problems[2].starts_with("tools.search_results"),
            "{problems:?}"
        );
    }

    #[test]
    fn ranking_weights_that_do_not_sum_to_one_are_refused() {
        let mut policy = HarnessPolicy::BUILTIN;
        policy.ranking.weights.exact = f(300_000);
        let problems = policy.validate().unwrap_err();
        assert!(problems[0].contains("sum to 1.05"), "{problems:?}");
    }

    #[test]
    fn a_fraction_is_exact_to_a_millionth_and_round_trips() {
        for text in ["0.25", "0.04", "0.000001", "1", "0"] {
            let value: f64 = text.parse().unwrap();
            let fraction = Fraction::from_decimal(value).unwrap();
            let json = serde_json::to_string(&fraction).unwrap();
            let back: Fraction = serde_json::from_str(&json).unwrap();
            assert_eq!(back, fraction, "{text} -> {json}");
        }
        assert!(Fraction::from_decimal(0.000_000_1).is_err());
        assert!(Fraction::from_decimal(1.5).is_err());
        assert!(Fraction::from_decimal(f64::NAN).is_err());
        assert_eq!(f(500_000).of(4_097), 2_048);
    }

    #[test]
    fn each_table_is_its_own_surface() {
        for table in PolicyTable::ALL {
            assert_eq!(PolicyTable::of(table.surface()), Some(table));
        }
        let mut other = HarnessPolicy::BUILTIN;
        other.context.transcript_tail_messages = 40;
        assert_eq!(
            HarnessPolicy::BUILTIN.differences(&other),
            vec![PolicyTable::ContextBudget]
        );
    }
}
