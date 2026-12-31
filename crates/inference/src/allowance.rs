//! What a provider says is left of its limits, and when a call may go within
//! them.
//!
//! Anthropic and OpenAI answer every call with how much of each limit is left
//! and how long until it is whole again, and refill it steadily, so what is
//! left at any moment between is known. Several agents calling one deployment
//! together would otherwise each find the limit by being refused; told what is
//! left, each waits its turn instead ([`crate::health::Health::pace`]).
//!
//! A refusal still says more than this does: these are counts the provider
//! rounds, of limits it may enforce over a shorter time than it names.

use std::time::Duration;

use oath_core::time::Timestamp;
use serde::{Deserialize, Serialize};

/// What a limit counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Counted {
    /// Calls.
    Requests,
    /// Every token of a prompt, read from a cache or not.
    Tokens,
    /// A prompt's tokens but those read from a cache.
    UncachedTokens,
    /// Tokens written in answer.
    OutputTokens,
}

/// What is left of one of a deployment's limits, as its provider said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allowance {
    /// What it counts.
    pub counted: Counted,
    /// The whole of it.
    pub limit: u64,
    /// What was left.
    pub remaining: u64,
    /// How long until it is whole again, in milliseconds.
    pub whole_in_ms: u64,
}

/// What a call asks of a deployment's limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Needs {
    /// Its prompt, in tokens.
    pub input_tokens: u64,
    /// Of it, what its provider holds in a cache from the call before.
    pub cached_tokens: u64,
}

impl Needs {
    /// What it takes of a limit counting `counted`: of the answer's tokens,
    /// that any may be written at all, since how many will be is not known.
    #[must_use]
    pub const fn of(self, counted: Counted) -> u64 {
        match counted {
            Counted::Requests | Counted::OutputTokens => 1,
            Counted::Tokens => self.input_tokens,
            Counted::UncachedTokens => self.input_tokens.saturating_sub(self.cached_tokens),
        }
    }
}

/// How long a limit that says nothing of its refilling takes to refill: the
/// providers count theirs by the minute.
const BY_THE_MINUTE: Duration = Duration::from_secs(60);

/// An allowance and when it was read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Left {
    pub(crate) allowance: Allowance,
    pub(crate) read_at: Timestamp,
}

impl Left {
    /// How long after `now` until `need` may be taken beside the `reserved` of
    /// calls that are to go first: nothing where it may be now.
    ///
    /// A need past the whole limit is asked for as the whole of it: it can
    /// never have more, and what its provider makes of it is its to say.
    pub(crate) fn free_in(&self, need: u64, reserved: u64, now: Timestamp) -> Duration {
        let Allowance {
            limit,
            remaining,
            whole_in_ms,
            ..
        } = self.allowance;
        let spent = limit.saturating_sub(remaining);
        // So many tokens come back in so many milliseconds.
        let (back, over) = if spent == 0 || whole_in_ms == 0 {
            (u128::from(limit), BY_THE_MINUTE.as_millis())
        } else {
            (u128::from(spent), u128::from(whole_in_ms))
        };
        if back == 0 {
            return Duration::ZERO;
        }
        let since = now.saturating_duration_since(self.read_at).as_millis();
        let left = (u128::from(remaining) + back * since / over).min(u128::from(limit));
        let wanted = u128::from(need.min(limit)) + u128::from(reserved);
        let wait = (wanted.saturating_sub(left) * over).div_ceil(back);
        Duration::from_millis(u64::try_from(wait).unwrap_or(u64::MAX))
    }
}

/// What a response's headers say is left of each limit, `header` reading one
/// by its name; none where they say nothing a wait could be told from.
pub(crate) fn read<'a>(header: impl Fn(&str) -> Option<&'a str>) -> Vec<Allowance> {
    let count = |name: &str| header(name)?.trim().parse::<u64>().ok();
    let anthropic = |counted: Counted, name: &str| {
        let said = |what: &str| format!("anthropic-ratelimit-{name}-{what}");
        // When it is whole, read against the response's own time, so nothing
        // turns on this host's clock agreeing with the provider's.
        let whole_at = Timestamp::parse_rfc3339(header(&said("reset"))?.trim()).ok()?;
        let answered_at = crate::codes::http_date(header("date")?.trim())?;
        Some(Allowance {
            counted,
            limit: count(&said("limit"))?,
            remaining: count(&said("remaining"))?,
            whole_in_ms: millis(whole_at.saturating_duration_since(answered_at)),
        })
    };
    let openai = |counted: Counted, name: &str| {
        let said = |what: &str| format!("x-ratelimit-{what}-{name}");
        Some(Allowance {
            counted,
            limit: count(&said("limit"))?,
            remaining: count(&said("remaining"))?,
            whole_in_ms: millis(length(header(&said("reset"))?.trim())?),
        })
    };
    [
        anthropic(Counted::Requests, "requests"),
        anthropic(Counted::UncachedTokens, "input-tokens"),
        anthropic(Counted::OutputTokens, "output-tokens"),
        openai(Counted::Requests, "requests"),
        openai(Counted::Tokens, "tokens"),
        openai(Counted::Tokens, "project-tokens"),
    ]
    .into_iter()
    .flatten()
    .filter(|allowance| allowance.limit > 0)
    .collect()
}

fn millis(length: Duration) -> u64 {
    u64::try_from(length.as_millis()).unwrap_or(u64::MAX)
}

/// A length as OpenAI writes one: `1s`, `6m0s`, `88ms`, `2m59.56s`, or a bare
/// count of seconds.
fn length(said: &str) -> Option<Duration> {
    if let Ok(seconds) = said.parse::<f64>() {
        return Duration::try_from_secs_f64(seconds).ok();
    }
    let mut total = Duration::ZERO;
    let mut rest = said;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let count: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let named = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit = match &rest[..named] {
            "ms" => 0.001,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3_600.0,
            "d" => 86_400.0,
            _ => return None,
        };
        rest = &rest[named..];
        total = total.checked_add(Duration::try_from_secs_f64(count * unit).ok()?)?;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH.saturating_add(Duration::from_secs(second.unsigned_abs()))
    }

    fn left(limit: u64, remaining: u64, whole_in: u64) -> Left {
        Left {
            allowance: Allowance {
                counted: Counted::Tokens,
                limit,
                remaining,
                whole_in_ms: whole_in * 1_000,
            },
            read_at: at(100),
        }
    }

    // What is left grows steadily to the whole and no further, and what others
    // are to take first is waited out too.
    #[test]
    fn a_call_waits_for_as_much_as_it_needs_to_refill_and_no_longer() {
        // 60,000 spent, back in a minute: a thousand a second.
        let left = left(100_000, 40_000, 60);
        assert_eq!(left.free_in(40_000, 0, at(100)), Duration::ZERO);
        assert_eq!(left.free_in(50_000, 0, at(100)), Duration::from_secs(10));
        assert_eq!(left.free_in(50_000, 0, at(106)), Duration::from_secs(4));
        assert_eq!(
            left.free_in(50_000, 20_000, at(100)),
            Duration::from_secs(30),
            "after the calls that go first"
        );
        assert_eq!(left.free_in(100_000, 0, at(9_000)), Duration::ZERO);
        assert_eq!(
            left.free_in(400_000, 0, at(9_000)),
            Duration::ZERO,
            "more than the whole is its provider's to judge"
        );
        assert_eq!(
            left.free_in(100_000, 10_000, at(9_000)),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn a_whole_limit_is_taken_to_refill_by_the_minute() {
        let left = left(60, 60, 0);
        assert_eq!(left.free_in(1, 0, at(100)), Duration::ZERO);
        assert_eq!(left.free_in(1, 60, at(100)), Duration::from_secs(1));
    }

    #[test]
    fn a_length_is_read_as_openai_writes_one() {
        for (said, seconds) in [
            ("1s", 1.0),
            ("6m0s", 360.0),
            ("88ms", 0.088),
            ("2m59.56s", 179.56),
            ("1h30m", 5_400.0),
            ("12", 12.0),
        ] {
            assert_eq!(
                length(said),
                Some(Duration::from_secs_f64(seconds)),
                "{said}"
            );
        }
        for said in ["soon", "1x", "s", "1s5"] {
            assert_eq!(length(said), None, "{said}");
        }
    }

    /// What `headers` say is left.
    fn said(headers: &[(&str, &str)]) -> Vec<Allowance> {
        read(|name| {
            headers
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, value)| *value)
        })
    }

    #[test]
    fn each_providers_headers_say_what_is_left() {
        let anthropic = said(&[
            ("date", "Mon, 28 Dec 2026 21:00:00 GMT"),
            ("anthropic-ratelimit-requests-limit", "1000"),
            ("anthropic-ratelimit-requests-remaining", "999"),
            ("anthropic-ratelimit-requests-reset", "2026-12-28T21:00:01Z"),
            ("anthropic-ratelimit-input-tokens-limit", "2000000"),
            ("anthropic-ratelimit-input-tokens-remaining", "500000"),
            (
                "anthropic-ratelimit-input-tokens-reset",
                "2026-12-28T21:00:45Z",
            ),
            // One that does not say when is no use to a wait.
            ("anthropic-ratelimit-output-tokens-limit", "400000"),
            ("anthropic-ratelimit-output-tokens-remaining", "0"),
        ]);
        assert_eq!(
            anthropic,
            [
                Allowance {
                    counted: Counted::Requests,
                    limit: 1_000,
                    remaining: 999,
                    whole_in_ms: 1_000,
                },
                Allowance {
                    counted: Counted::UncachedTokens,
                    limit: 2_000_000,
                    remaining: 500_000,
                    whole_in_ms: 45_000,
                },
            ]
        );
        let openai = said(&[
            ("x-ratelimit-limit-tokens", "150000"),
            ("x-ratelimit-remaining-tokens", "149984"),
            ("x-ratelimit-reset-tokens", "6m0s"),
        ]);
        assert_eq!(
            openai,
            [Allowance {
                counted: Counted::Tokens,
                limit: 150_000,
                remaining: 149_984,
                whole_in_ms: 360_000,
            }]
        );
    }
}
