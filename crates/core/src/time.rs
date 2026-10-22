//! Canonical time representation and clock injection.
//!
//! The design requires a single consistent UTC representation, rendered in a
//! user locale only at the frontend. Deterministic tests require that nothing in
//! the domain reads the wall clock implicitly, so every timestamp-producing path
//! takes a [`Clock`].

use std::fmt;
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

use crate::error::DomainError;

/// A UTC instant with nanosecond resolution.
///
/// The canonical textual form is RFC 3339 with a `Z` offset and **always nine
/// subsecond digits**.
///
/// The fixed width is the point. The design keeps timestamps in a consistent
/// UTC representation, and every `ORDER BY created_at` in the store depends on
/// the text sorting chronologically. RFC 3339 permits omitting a zero fraction,
/// and that permission is a trap: `"…T00:00:00Z"` and `"…T00:00:00.002Z"`
/// differ in width, and `'Z'` (0x5A) sorts *after* `'.'` (0x2E), so the earlier
/// instant would sort last. Any instant landing exactly on a second — which a
/// real clock does regularly — would be mis-ordered against its own second's
/// neighbours. Padding removes the possibility rather than documenting it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    /// The Unix epoch.
    pub const UNIX_EPOCH: Self = Self(OffsetDateTime::UNIX_EPOCH);

    /// Wrap an [`OffsetDateTime`], normalising it to UTC.
    #[must_use]
    pub fn from_offset_date_time(value: OffsetDateTime) -> Self {
        Self(value.to_offset(UtcOffset::UTC))
    }

    /// The underlying UTC [`OffsetDateTime`].
    #[must_use]
    pub const fn as_offset_date_time(&self) -> OffsetDateTime {
        self.0
    }

    /// Construct from whole nanoseconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidTimestamp`] when the value is outside the
    /// representable range.
    pub fn from_unix_nanos(nanos: i128) -> Result<Self, DomainError> {
        OffsetDateTime::from_unix_timestamp_nanos(nanos)
            .map(Self)
            .map_err(|e| DomainError::InvalidTimestamp(e.to_string()))
    }

    /// Whole nanoseconds since the Unix epoch.
    #[must_use]
    pub fn unix_nanos(&self) -> i128 {
        self.0.unix_timestamp_nanos()
    }

    /// This moment plus `duration`, or the latest representable moment if
    /// that would overflow. A deadline that cannot be represented is one that
    /// never arrives, which is the direction a bound on a question can fail.
    #[must_use]
    pub fn saturating_add(&self, duration: std::time::Duration) -> Self {
        Self(
            self.0
                .saturating_add(time::Duration::try_from(duration).unwrap_or(time::Duration::MAX)),
        )
    }

    /// How long after `earlier` this moment is, or nothing if it is not
    /// after it: a clock set back measures no time, never a negative one.
    #[must_use]
    pub fn saturating_duration_since(&self, earlier: Self) -> std::time::Duration {
        let nanos = (self.unix_nanos() - earlier.unix_nanos()).max(0);
        std::time::Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    /// The canonical RFC 3339 UTC textual form, with nine subsecond digits.
    #[must_use]
    pub fn to_rfc3339(&self) -> String {
        // A fixed-width description rather than the well-known `Rfc3339`, which
        // elides a zero fraction and would break lexicographic ordering.
        const CANONICAL: &[time::format_description::BorrowedFormatItem<'static>] = format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
        );
        self.0
            .format(CANONICAL)
            .unwrap_or_else(|_| self.0.unix_timestamp_nanos().to_string())
    }

    /// Parse an RFC 3339 timestamp.
    ///
    /// Accepts any valid RFC 3339 input, including forms with no fraction or a
    /// non-UTC offset, and normalises to UTC. Only *output* is constrained to
    /// the fixed-width canonical form.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidTimestamp`] when the input is not RFC 3339.
    pub fn parse_rfc3339(s: &str) -> Result<Self, DomainError> {
        OffsetDateTime::parse(s, &Rfc3339)
            .map(Self::from_offset_date_time)
            .map_err(|e| DomainError::InvalidTimestamp(e.to_string()))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Timestamp({})", self.to_rfc3339())
    }
}

impl FromStr for Timestamp {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_rfc3339(s)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse_rfc3339(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for Timestamp {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Timestamp")
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "format": "date-time",
            "description": "UTC instant in RFC 3339 form.",
        })
    }
}

/// Source of the current time.
///
/// Injected rather than read implicitly so that persistence, event, and artifact
/// tests are deterministic.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// The current instant.
    fn now(&self) -> Timestamp;
}

/// A [`Clock`] backed by the host wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_offset_date_time(OffsetDateTime::now_utc())
    }
}

/// A [`Clock`] that returns a caller-controlled instant.
///
/// Each call to [`FixedClock::now`] advances by the configured step, so a test
/// gets distinct-but-predictable timestamps without touching the wall clock.
#[derive(Debug)]
pub struct FixedClock {
    start_nanos: i128,
    step_nanos: i64,
    ticks: AtomicI64,
    /// Time moved forward by [`FixedClock::advance`], beyond the ticks.
    advanced_nanos: AtomicI64,
    // Guards `set` so a reset is observed atomically alongside the tick counter.
    reset_lock: Mutex<()>,
}

impl FixedClock {
    /// A clock starting at `start`, advancing by `step_nanos` on every read.
    #[must_use]
    pub fn new(start: Timestamp, step_nanos: i64) -> Self {
        Self {
            start_nanos: start.unix_nanos(),
            step_nanos,
            ticks: AtomicI64::new(0),
            advanced_nanos: AtomicI64::new(0),
            reset_lock: Mutex::new(()),
        }
    }

    /// A clock frozen at `start`.
    #[must_use]
    pub fn frozen(start: Timestamp) -> Self {
        Self::new(start, 0)
    }

    /// Rewind the clock to its starting instant.
    pub fn reset(&self) {
        let _guard = self.reset_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.ticks.store(0, Ordering::SeqCst);
        self.advanced_nanos.store(0, Ordering::SeqCst);
    }

    /// Move the clock forward by `by`, as if that much time had passed, for a
    /// test about a deadline. Saturates rather than wrapping.
    pub fn advance(&self, by: std::time::Duration) {
        let by = i64::try_from(by.as_nanos()).unwrap_or(i64::MAX);
        let _ = self
            .advanced_nanos
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                Some(now.saturating_add(by))
            });
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        let tick = self.ticks.fetch_add(1, Ordering::SeqCst);
        let nanos = self.start_nanos
            + i128::from(self.step_nanos) * i128::from(tick)
            + i128::from(self.advanced_nanos.load(Ordering::SeqCst));
        Timestamp::from_unix_nanos(nanos).unwrap_or(Timestamp::UNIX_EPOCH)
    }
}

impl<T: Clock + ?Sized> Clock for std::sync::Arc<T> {
    fn now(&self) -> Timestamp {
        (**self).now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A clock set back between two readings measures nothing, never a
    // negative duration.
    #[test]
    fn a_duration_since_a_later_moment_is_none_of_it() {
        let earlier = Timestamp::from_unix_nanos(1_000).unwrap();
        let later = Timestamp::from_unix_nanos(4_500).unwrap();
        assert_eq!(
            later.saturating_duration_since(earlier),
            std::time::Duration::from_nanos(3_500)
        );
        assert_eq!(
            earlier.saturating_duration_since(later),
            std::time::Duration::ZERO
        );
    }

    #[test]
    fn rfc3339_round_trips_through_serde() {
        let ts = Timestamp::from_unix_nanos(1_724_000_000_123_456_789).unwrap();
        let json = serde_json::to_string(&ts).unwrap();
        assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), ts);
    }

    #[test]
    fn canonical_form_is_utc_and_lexicographically_ordered() {
        let earlier = Timestamp::from_unix_nanos(1_000_000_000_000_000_000).unwrap();
        let later = Timestamp::from_unix_nanos(2_000_000_000_000_000_000).unwrap();
        assert!(earlier.to_rfc3339().ends_with('Z'));
        assert!(earlier.to_rfc3339() < later.to_rfc3339());
    }

    #[test]
    fn an_instant_exactly_on_a_second_still_sorts_before_a_later_one() {
        // The failure this guards against: RFC 3339 lets a zero fraction be
        // omitted, and `'Z' > '.'`, so an unpadded whole second sorts *after*
        // the millisecond that follows it. Every `ORDER BY created_at` in the
        // store rests on this not happening.
        let on_the_second = Timestamp::from_unix_nanos(0).unwrap();
        let two_millis_later = Timestamp::from_unix_nanos(2_000_000).unwrap();
        assert!(on_the_second < two_millis_later);
        assert!(
            on_the_second.to_rfc3339() < two_millis_later.to_rfc3339(),
            "{} must sort before {}",
            on_the_second.to_rfc3339(),
            two_millis_later.to_rfc3339()
        );
    }

    #[test]
    fn the_canonical_form_is_fixed_width() {
        let widths: std::collections::BTreeSet<usize> = [
            0,
            1,
            2_000_000,
            1_724_000_000_123_456_789,
            1_000_000_000_000_000_000,
        ]
        .into_iter()
        .map(|n| Timestamp::from_unix_nanos(n).unwrap().to_rfc3339().len())
        .collect();
        assert_eq!(
            widths.len(),
            1,
            "every canonical timestamp must be the same width"
        );
        assert_eq!(
            Timestamp::UNIX_EPOCH.to_rfc3339(),
            "1970-01-01T00:00:00.000000000Z"
        );
    }

    #[test]
    fn non_utc_input_is_normalised() {
        let ts = Timestamp::parse_rfc3339("2026-08-31T12:00:00+02:00").unwrap();
        assert_eq!(ts.to_rfc3339(), "2026-08-31T10:00:00.000000000Z");
    }

    #[test]
    fn an_unpadded_input_still_parses() {
        // Only output is constrained; a timestamp written by an older build or
        // an external system must still be readable.
        let ts = Timestamp::parse_rfc3339("2026-08-31T10:00:00Z").unwrap();
        assert_eq!(ts.to_rfc3339(), "2026-08-31T10:00:00.000000000Z");
    }

    #[test]
    fn fixed_clock_is_deterministic() {
        let clock = FixedClock::new(Timestamp::UNIX_EPOCH, 1_000);
        assert_eq!(clock.now().unix_nanos(), 0);
        assert_eq!(clock.now().unix_nanos(), 1_000);
        assert_eq!(clock.now().unix_nanos(), 2_000);
        clock.reset();
        assert_eq!(clock.now().unix_nanos(), 0);
    }

    #[test]
    fn frozen_clock_never_advances() {
        let clock = FixedClock::frozen(Timestamp::UNIX_EPOCH);
        assert_eq!(clock.now(), clock.now());
    }
}
