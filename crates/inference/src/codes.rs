//! What each provider's error codes mean, and what a failed response says of
//! trying again.
//!
//! One table for each provider, read by its adapter whether the failure came
//! as an HTTP status before anything streamed or as an event after, so one
//! code is never two classes. A code is read before the provider's words and
//! before its status: a status covers many causes, and a code names one.
//!
//! Three kinds of failure are told apart here that a status alone runs
//! together:
//!
//! * **A policy block** is [`ErrorClass::ContentPolicy`], whatever its status,
//!   and so is never sent again by any path: OpenAI answers one `403` or
//!   `400`, which would otherwise be a credential's failure, tried on another
//!   deployment, or a malformed request, sent again without what it carried.
//! * **An account that cannot pay** is [`ErrorClass::Billing`], though both
//!   providers answer it `429`, as they answer a rate that passes: waiting
//!   does nothing, and the person is told which limit was reached.
//! * **A rate** is [`ErrorClass::RateLimit`], and [`Hints`] says how long to
//!   wait where the provider does.
//!
//! **Provisional**, the codes: as each provider's pages list them, read
//! 2026-12-28. A code not here is classed by the provider's words and its
//! status, as every failure was before.

use std::time::Duration;

use oath_core::time::Timestamp;
use serde_json::Value;

use crate::error::{ErrorClass, ProviderError};
use crate::http::HttpResponse;

/// What a code says of a failure: its class, and what the person is told in
/// front of the provider's own words, nothing where those say enough.
pub(crate) type Coded = (ErrorClass, &'static str);

/// What a policy block tells the person in front of the provider's words.
const BLOCKED: &str = "the provider's policy blocked this, and it is not sent again";

/// Whether a provider's words for a request it calls invalid say its policy
/// blocked it: OpenAI's `invalid_prompt` is either, and only the words tell.
fn says_policy(message: &str) -> bool {
    let message = message.to_lowercase();
    ["policy", "policies", "moderation", "flagged", "safety"]
        .iter()
        .any(|word| message.contains(word))
}

/// The class of an error of OpenAI's, or of a server speaking its formats, by
/// its `code`, its `type` and, for the codes that cover two causes, its
/// message and the parameter it names; nothing for a code not known.
///
/// The billing codes arrive with the type `insufficient_quota`, which older
/// answers gave as the code itself, so the type is read where the code says
/// nothing.
pub(crate) fn openai(error: &Value) -> Option<Coded> {
    let code = error["code"].as_str().unwrap_or_default();
    let kind = error["type"].as_str().unwrap_or_default();
    let message = error["message"].as_str().unwrap_or_default();
    let param = error["param"].as_str().unwrap_or_default();
    Some(match code {
        "rate_limit_exceeded" => (ErrorClass::RateLimit, ""),
        "slow_down" => (
            ErrorClass::RateLimit,
            "requests grew faster than the provider allows",
        ),
        "server_is_overloaded" => (ErrorClass::Overloaded, ""),
        "flex_unavailable" => (
            ErrorClass::Overloaded,
            "the provider has no room for its cheaper way of serving now",
        ),
        "server_error" => (ErrorClass::ProviderInternal, ""),
        "credit_balance_exhausted" => (ErrorClass::Billing, "the account is out of credit"),
        "billing_not_active" => (
            ErrorClass::Billing,
            "the account's billing is not active, which its owner can put right",
        ),
        "organization_spend_limit_exceeded" => (
            ErrorClass::Billing,
            "the organization reached the monthly spending limit set for it; raise it, or wait \
             for the month to turn",
        ),
        "project_spend_limit_exceeded" => (
            ErrorClass::Billing,
            "the project reached the monthly spending limit set for it; raise it, or wait for \
             the month to turn",
        ),
        "api_key_spend_limit_exceeded" => (
            ErrorClass::Billing,
            "the key reached the monthly spending limit set for it; raise it, or wait for the \
             month to turn",
        ),
        "organization_usage_limit_exceeded" => (
            ErrorClass::Billing,
            "the organization reached the monthly usage its provider allows it; ask the \
             provider for more, since a spending limit does not raise it",
        ),
        "insufficient_quota" | "billing_hard_limit_reached" => (
            ErrorClass::Billing,
            "the account is out of credit or at a limit on its spending",
        ),
        "cyber_policy" => (
            ErrorClass::ContentPolicy,
            "the provider's cybersecurity policy blocked this, and it is not sent again; it \
             says the account may lose the model for a time",
        ),
        "misalignment_policy_violation" => (
            ErrorClass::ContentPolicy,
            "the provider stopped this conversation for what the agent was doing; look at what \
             it did before going on, and nothing of this is sent again",
        ),
        "bio_policy" | "image_content_policy_violation" | "content_policy_violation" => {
            (ErrorClass::ContentPolicy, BLOCKED)
        }
        // One word for a policy block and for an input the API cannot read.
        "invalid_prompt" if says_policy(message) => (ErrorClass::ContentPolicy, BLOCKED),
        "context_length_exceeded" => (ErrorClass::ContextOverflow, ""),
        "model_not_found" => (ErrorClass::NotFound, ""),
        "invalid_api_key" => (ErrorClass::Authentication, ""),
        "unsupported_parameter" | "unknown_parameter" | "unsupported_value" => {
            (ErrorClass::UnsupportedParameter, "")
        }
        // A tool's schema, or the one the answer is held to, which another
        // deployment may take.
        "invalid_function_parameters" => (ErrorClass::InvalidToolSchema, ""),
        "invalid_json_schema" if param.starts_with("tools") => (ErrorClass::InvalidToolSchema, ""),
        "invalid_json_schema" => (ErrorClass::UnsupportedParameter, ""),
        // A policy's code named since: every one listed ends so.
        other if other.ends_with("_policy") || other.ends_with("_policy_violation") => {
            (ErrorClass::ContentPolicy, BLOCKED)
        }
        _ if kind == "insufficient_quota" => (
            ErrorClass::Billing,
            "the account is out of credit or at a limit on its spending",
        ),
        // What Microsoft calls a failure that comes part way through an answer.
        _ if kind == "too_many_requests" => (ErrorClass::RateLimit, ""),
        _ if kind == "forbidden" => (ErrorClass::Authorization, ""),
        _ if kind == "user_error" => (ErrorClass::InvalidRequest, ""),
        _ => return amazon(kind),
    })
}

/// How the Messages API's `400` for a spending limit its owner set begins, for
/// the organization and for a workspace: the one failure of an account that
/// cannot pay it gives no code.
const SPEND_LIMIT_SAID: [&str; 2] = [
    "You have reached your specified API usage limits",
    "You have reached your specified workspace API usage limits",
];

/// The class of an error of the Messages API by its code, its words and its
/// type, `status` that of its response, `200` for one that came in a stream;
/// nothing where only the status says.
///
/// Its `type` covers several causes, and `error.details.error_code` names one.
/// Three causes have neither a code nor a type of their own and are read in
/// their words, as its pages quote them.
pub(crate) fn anthropic(status: u16, error: &Value) -> Option<Coded> {
    let kind = error["type"].as_str().unwrap_or_default();
    let message = error["message"].as_str().unwrap_or_default();
    if let Some(coded) = amazon(kind) {
        return Some(coded);
    }
    match error["details"]["error_code"].as_str() {
        Some("enforced_spend_limit_reached") => {
            return Some((
                ErrorClass::Billing,
                "the organization reached the monthly spending its provider's tier allows; a \
                 higher tier restores it sooner",
            ));
        }
        Some("ramp_limit_exceeded") => {
            return Some((
                ErrorClass::RateLimit,
                "requests grew faster than the provider allows",
            ));
        }
        Some("schema_compilation_rate_limit_exceeded") => {
            return Some((
                ErrorClass::RateLimit,
                "the provider has compiled as many result schemas as it will for now",
            ));
        }
        _ => {}
    }
    if SPEND_LIMIT_SAID
        .iter()
        .any(|said| message.starts_with(said))
    {
        return Some((
            ErrorClass::Billing,
            "the spending limit set for this account was reached; raise or remove it at \
             platform.claude.com/spending/spend-limits",
        ));
    }
    if message.contains("credit balance is too low") {
        return Some((
            ErrorClass::Billing,
            "the account is out of credit; add some at platform.claude.com/spending/billing",
        ));
    }
    if message.contains("blocked by content filtering policy") {
        return Some((ErrorClass::ContentPolicy, BLOCKED));
    }
    if message.contains("must have data retention enabled") {
        return Some((
            ErrorClass::Authorization,
            "this model needs its provider to keep what is sent for 30 days, which the account \
             does not allow",
        ));
    }
    // A streamed error has no status of its own, and past `500` the type says
    // more than the status does: a `timeout_error` comes with a `500` too, and
    // an `overloaded_error` with a `503`.
    if (200..300).contains(&status) || status >= 500 {
        let class = match kind {
            "overloaded_error" => ErrorClass::Overloaded,
            "rate_limit_error" => ErrorClass::RateLimit,
            "api_error" => ErrorClass::ProviderInternal,
            "authentication_error" => ErrorClass::Authentication,
            "permission_error" => ErrorClass::Authorization,
            "billing_error" => ErrorClass::Billing,
            // The model or endpoint is the deployment's, not the request's.
            "not_found_error" => ErrorClass::NotFound,
            "invalid_request_error" | "request_too_large" => ErrorClass::InvalidRequest,
            "timeout_error" => ErrorClass::Timeout,
            _ => return None,
        };
        return Some((class, ""));
    }
    None
}

/// The class of what Amazon calls a failure, in an error's status or within a stream, and
/// what a person is told of one whose cause is the account; nothing for a name not known,
/// nor for one whose words say more than it does.
pub(crate) fn amazon(name: &str) -> Option<Coded> {
    let name = name.strip_suffix("Exception").unwrap_or(name);
    let is = |known: &str| name.eq_ignore_ascii_case(known);
    let class = if is("throttling") || is("tooManyRequests") {
        (ErrorClass::RateLimit, "")
    } else if is("serviceQuotaExceeded") {
        (
            ErrorClass::RateLimit,
            "the account used what its quota at Amazon allows; its owner can ask for more in \
             Service Quotas",
        )
    } else if is("modelNotReady") || is("serviceUnavailable") {
        (ErrorClass::Overloaded, "")
    } else if is("modelTimeout") || is("requestTimeout") {
        (ErrorClass::Timeout, "")
    } else if [
        "internalServer",
        "internalFailure",
        "modelStreamError",
        "modelError",
    ]
    .into_iter()
    .any(is)
    {
        (ErrorClass::ProviderInternal, "")
    } else if is("accessDenied") {
        (
            ErrorClass::Authorization,
            "the caller may not run this model: its owner allows it in Amazon's console, under \
             model access and in the caller's own permissions",
        )
    } else if is("resourceNotFound") {
        (ErrorClass::NotFound, "")
    } else if is("expiredToken")
        || is("unrecognizedClient")
        || is("invalidClientTokenId")
        || is("incompleteSignature")
        || is("invalidSignature")
    {
        (ErrorClass::Authentication, "")
    } else {
        return None;
    };
    Some(class)
}

/// The class of an error of Google's Interactions API by its `code`, and its words
/// where a code covers two causes; nothing for a code not known.
///
/// A call the model wrote badly is not here: it is no failure of the provider's,
/// and its adapter tells it apart ([`google_wrote_badly`]).
pub(crate) fn google(code: &str, message: &str) -> Option<Coded> {
    let said = message.to_lowercase();
    Some(match code {
        "authentication" => (ErrorClass::Authentication, ""),
        "permission_denied" => (ErrorClass::Authorization, ""),
        "payment_required" => (ErrorClass::Billing, "the project is out of credit"),
        "failed_precondition" if said.contains("billing") => (
            ErrorClass::Billing,
            "the project's billing is not active, which its owner can put right",
        ),
        "not_found" | "model_not_found" => (ErrorClass::NotFound, ""),
        "rate_limit_exceeded" | "too_many_requests" => (ErrorClass::RateLimit, ""),
        "quota_exceeded" => (
            ErrorClass::RateLimit,
            "the project used what a day allows it; its day begins at midnight in Los Angeles",
        ),
        "service_unavailable" => (ErrorClass::Overloaded, ""),
        "api_error" | "aborted" => (ErrorClass::ProviderInternal, ""),
        "deadline_exceeded" | "gateway_timeout" => (ErrorClass::Timeout, ""),
        "parameter_unknown" | "out_of_range" | "unimplemented" => {
            (ErrorClass::UnsupportedParameter, "")
        }
        "safety" | "jailbreak" => (ErrorClass::SafetyRefusal, ""),
        "recitation" | "prohibited_content" | "blocklist" | "spii" | "language"
        | "content_blocked" => (ErrorClass::ContentPolicy, BLOCKED),
        _ => return None,
    })
}

/// Whether Google's `code` says the model wrote its answer so that none of it
/// could be read.
pub(crate) fn google_wrote_badly(code: &str) -> bool {
    matches!(
        code,
        "malformed_function_call"
            | "malformed_tool_call"
            | "unexpected_tool_call"
            | "too_many_tool_calls"
            | "missing_thought_signature"
    )
}

/// How long it is from `now` until a day of Google's limits ends, at the next
/// midnight in Los Angeles.
///
/// Its clocks go an hour forward on March's second Sunday and back on November's
/// first, at two in the morning, so a midnight on either day comes before the
/// change.
pub(crate) fn until_googles_midnight(now: Timestamp) -> Duration {
    use time::{Date, Month, UtcOffset, Weekday};
    // The date of `month`'s `nth` Sunday in `year`.
    let sunday = |year: i32, month: Month, nth: u8| -> Option<Date> {
        let first = Date::from_calendar_date(year, month, 1).ok()?;
        let to_sunday = (7 - first.weekday().number_days_from_sunday()) % 7;
        debug_assert_eq!(Weekday::Sunday.number_days_from_sunday(), 0);
        Date::from_calendar_date(year, month, 1 + to_sunday + 7 * (nth - 1)).ok()
    };
    // Whether the midnight that begins `day` is in summer time.
    let summer = |day: Date| {
        let (Some(from), Some(to)) = (
            sunday(day.year(), Month::March, 2),
            sunday(day.year(), Month::November, 1),
        ) else {
            return false;
        };
        day > from && day <= to
    };
    let midnight = |day: Date| {
        let hours = if summer(day) { -7 } else { -8 };
        UtcOffset::from_hms(hours, 0, 0)
            .ok()
            .map(|offset| day.midnight().assume_offset(offset))
    };
    let at = now.as_offset_date_time();
    // The first of the next midnights there that is still ahead: this moment's
    // date in UTC is the date there or the day after it.
    std::iter::successors(at.date().previous_day(), |day| day.next_day())
        .take(4)
        .filter_map(midnight)
        .find(|midnight| *midnight > at)
        .and_then(|midnight| Duration::try_from(midnight - at).ok())
        .unwrap_or(Duration::from_secs(24 * 60 * 60))
}

/// What is known of a failure of HTTP `status` before the status itself is
/// read: what its code says, `coded`, and what its words do
/// ([`crate::error::class_by_words`]). The code comes first, since it names one
/// cause, but where it says only that the server failed or that something was
/// not taken: words saying the server ran out of memory, or that the output
/// asked for was too much, say more than that.
pub(crate) fn known(status: u16, coded: Option<Coded>, message: &str) -> Option<Coded> {
    let by_words = crate::error::class_by_words(status, message);
    match coded {
        Some((ErrorClass::ProviderInternal | ErrorClass::UnsupportedParameter, "")) => {
            by_words.or(coded)
        }
        Some(_) => coded,
        None => by_words,
    }
}

/// `said` in front of `message`, the provider's own words; either alone where
/// the other is empty.
pub(crate) fn before(said: &str, message: &str) -> String {
    match (said.is_empty(), message.is_empty()) {
        (true, _) => message.to_owned(),
        (false, true) => said.to_owned(),
        (false, false) => format!("{said}: {message}"),
    }
}

/// What a failed response says of trying again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Hints {
    /// How long to wait, in milliseconds.
    retry_after_ms: Option<u64>,
    /// Whether to try at all, where it says.
    should_retry: Option<bool>,
    /// What it says is left of its limits.
    allowances: Vec<crate::allowance::Allowance>,
}

impl Hints {
    /// What `response`'s headers say: `retry-after-ms`, then `retry-after` in
    /// seconds or as an HTTP date, and `x-should-retry`. A date is read
    /// against the response's own `date`, so nothing turns on this host's
    /// clock agreeing with the provider's; one without a `date` beside it, or
    /// in the past, says nothing.
    pub(crate) fn of(response: &HttpResponse) -> Self {
        let read = |name: &str| response.header(name).map(str::trim);
        // A count of `unit`s, a part of one waited out whole.
        let counted = |value: &str, unit: Duration| -> Option<Duration> {
            let count: f64 = value.parse().ok()?;
            Duration::try_from_secs_f64(count * unit.as_secs_f64()).ok()
        };
        let wait = read("retry-after-ms")
            .and_then(|value| counted(value, Duration::from_millis(1)))
            .or_else(|| {
                let value = read("retry-after")?;
                counted(value, Duration::from_secs(1)).or_else(|| {
                    let until = http_date(value)?;
                    let now = http_date(read("date")?)?;
                    Some(until.saturating_duration_since(now)).filter(|wait| !wait.is_zero())
                })
            });
        Self {
            retry_after_ms: wait.map(|wait| u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)),
            should_retry: match read("x-should-retry") {
                Some("true") => Some(true),
                Some("false") => Some(false),
                _ => None,
            },
            allowances: crate::allowance::read(|name| response.header(name)),
        }
    }

    /// `error`, saying so.
    pub(crate) fn on(self, mut error: ProviderError) -> ProviderError {
        error.retry_after_ms = self.retry_after_ms;
        error.should_retry = self.should_retry;
        if !self.allowances.is_empty() {
            error.beside().allowances = self.allowances;
        }
        error
    }
}

/// An HTTP date in the one form a server may write, `Sun, 06 Nov 1994
/// 08:49:37 GMT`.
pub(crate) fn http_date(value: &str) -> Option<Timestamp> {
    const IMF_FIXDATE: &[time::format_description::BorrowedFormatItem<'static>] = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    time::PrimitiveDateTime::parse(value, IMF_FIXDATE)
        .ok()
        .map(|at| Timestamp::from_offset_date_time(at.assume_utc()))
}

/// When a provider's `message` says access returns, `2027-09-01 at 00:00 UTC`,
/// as the Messages API writes it: what a deployment held for its spending is
/// said to wait for.
pub(crate) fn access_resumes(message: &str) -> Option<Timestamp> {
    const SAID: &[time::format_description::BorrowedFormatItem<'static>] =
        time::macros::format_description!("[year]-[month]-[day] at [hour]:[minute] UTC");
    /// How long what [`SAID`] reads is.
    const LENGTH: usize = "2027-09-01 at 00:00 UTC".len();
    message
        .char_indices()
        .filter(|(_, c)| c.is_ascii_digit())
        .find_map(|(at, _)| {
            let said = message.get(at..at + LENGTH)?;
            time::PrimitiveDateTime::parse(said, SAID).ok()
        })
        .map(|at| Timestamp::from_offset_date_time(at.assume_utc()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn answered(headers: &[(&str, &str)]) -> HttpResponse {
        HttpResponse {
            status: 429,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: Vec::new(),
            peer: None,
        }
    }

    // Every code OpenAI lists for an account that cannot pay is that, not a
    // rate to wait out, and each says which limit it was; an answer with only
    // the type says so too.
    #[test]
    fn an_account_that_cannot_pay_is_never_taken_for_a_passing_rate() {
        let mut said = std::collections::BTreeSet::new();
        for code in [
            "credit_balance_exhausted",
            "billing_not_active",
            "organization_spend_limit_exceeded",
            "project_spend_limit_exceeded",
            "api_key_spend_limit_exceeded",
            "organization_usage_limit_exceeded",
        ] {
            let (class, words) =
                openai(&json!({ "code": code, "type": "insufficient_quota" })).unwrap();
            assert_eq!(class, ErrorClass::Billing, "{code}");
            assert!(said.insert(words), "{code} says its own");
        }
        for error in [
            json!({ "code": "insufficient_quota" }),
            json!({ "code": null, "type": "insufficient_quota" }),
            json!({ "code": "a_limit_named_since", "type": "insufficient_quota" }),
        ] {
            assert_eq!(openai(&error).map(|c| c.0), Some(ErrorClass::Billing));
        }
        assert_eq!(
            openai(&json!({ "code": "rate_limit_exceeded", "type": "requests" })).map(|c| c.0),
            Some(ErrorClass::RateLimit)
        );
    }

    // A policy block is one whatever it arrives as, a policy named since
    // included; an input the API could not read is not.
    #[test]
    fn a_policy_block_is_never_a_credential_or_a_malformed_request() {
        for code in [
            "cyber_policy",
            "bio_policy",
            "misalignment_policy_violation",
            "image_content_policy_violation",
            "a_new_policy_violation",
        ] {
            assert_eq!(
                openai(&json!({ "code": code, "type": "invalid_request_error" })).map(|c| c.0),
                Some(ErrorClass::ContentPolicy),
                "{code}"
            );
        }
        let prompt = |message: &str| {
            openai(&json!({ "code": "invalid_prompt", "message": message })).map(|c| c.0)
        };
        assert_eq!(
            prompt("Invalid prompt: it was flagged as potentially violating our usage policy."),
            Some(ErrorClass::ContentPolicy)
        );
        assert_eq!(prompt("Invalid prompt: an item has no content."), None);
        assert_eq!(
            anthropic(
                400,
                &json!({
                    "type": "invalid_request_error",
                    "message": "Output blocked by content filtering policy"
                })
            )
            .map(|c| c.0),
            Some(ErrorClass::ContentPolicy)
        );
    }

    // Both ways the Messages API says a spending limit was reached, one with a
    // `429` and one with a `400`, are the account's.
    #[test]
    fn a_spending_limit_of_anthropics_is_the_accounts_by_its_code_or_its_words() {
        for (status, error) in [
            (
                429,
                json!({
                    "type": "rate_limit_error",
                    "message": "You have reached your API usage limits: your organization has \
                                crossed its monthly API usage threshold. You will regain access \
                                on 2027-09-01 at 00:00 UTC.",
                    "details": { "error_code": "enforced_spend_limit_reached" }
                }),
            ),
            (
                400,
                json!({
                    "type": "invalid_request_error",
                    "message": "You have reached your specified API usage limits. You will \
                                regain access on 2027-09-01 at 00:00 UTC."
                }),
            ),
            (
                400,
                json!({
                    "type": "invalid_request_error",
                    "message": "You have reached your specified workspace API usage limits."
                }),
            ),
            (
                400,
                json!({
                    "type": "invalid_request_error",
                    "message": "Your credit balance is too low to access the Anthropic API."
                }),
            ),
        ] {
            assert_eq!(
                anthropic(status, &error).map(|c| c.0),
                Some(ErrorClass::Billing),
                "{error}"
            );
        }
        assert_eq!(
            anthropic(
                429,
                &json!({ "type": "rate_limit_error", "message": "too many tokens" })
            ),
            None,
            "a rate is left to its status"
        );
    }

    #[test]
    fn a_messages_error_past_500_or_in_a_stream_is_classed_by_its_type() {
        for (status, kind, class) in [
            (500, "timeout_error", ErrorClass::Timeout),
            (503, "overloaded_error", ErrorClass::Overloaded),
            (200, "overloaded_error", ErrorClass::Overloaded),
            (200, "rate_limit_error", ErrorClass::RateLimit),
            (200, "billing_error", ErrorClass::Billing),
            (200, "not_found_error", ErrorClass::NotFound),
        ] {
            assert_eq!(
                anthropic(status, &json!({ "type": kind })).map(|c| c.0),
                Some(class),
                "{status} {kind}"
            );
        }
        assert_eq!(anthropic(200, &json!({ "type": "new_error" })), None);
    }

    #[test]
    fn a_wait_is_read_in_milliseconds_seconds_and_as_a_date() {
        let wait = |headers: &[(&str, &str)]| Hints::of(&answered(headers)).retry_after_ms;
        assert_eq!(
            wait(&[("retry-after-ms", "56000"), ("retry-after", "1")]),
            Some(56_000),
            "the finer first"
        );
        assert_eq!(wait(&[("retry-after", "56")]), Some(56_000));
        assert_eq!(wait(&[("retry-after", "0.5")]), Some(500));
        assert_eq!(
            wait(&[
                ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
                ("retry-after", "Sun, 06 Nov 1994 08:50:07 GMT"),
            ]),
            Some(30_000)
        );
        for headers in [
            &[("retry-after", "Sun, 06 Nov 1994 08:50:07 GMT")][..],
            &[
                ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
                ("retry-after", "Sun, 06 Nov 1994 08:49:07 GMT"),
            ],
            &[("retry-after", "soon")],
            &[("retry-after", "-5")],
            &[("retry-after-ms", "NaN")],
            &[],
        ] {
            assert_eq!(wait(headers), None, "{headers:?}");
        }
    }

    #[test]
    fn a_provider_saying_not_to_retry_is_heard() {
        let said = |value: &str| Hints::of(&answered(&[("x-should-retry", value)])).should_retry;
        assert_eq!(said("false"), Some(false));
        assert_eq!(said("true"), Some(true));
        assert_eq!(said("maybe"), None);
    }

    #[test]
    fn when_access_returns_is_read_where_it_is_said() {
        assert_eq!(
            access_resumes("You will regain access on 2027-09-01 at 00:00 UTC.")
                .map(|at| at.to_rfc3339()),
            Some("2027-09-01T00:00:00.000000000Z".to_owned())
        );
        for silent in [
            "You will regain access soon",
            "2026-99-01 at 00:00 UTC",
            "é 2026-09",
        ] {
            assert_eq!(access_resumes(silent), None, "{silent}");
        }
    }

    // A code that says only that the server failed gives way to words saying it
    // ran out of memory; one that names a cause does not.
    #[test]
    fn words_say_more_than_a_code_that_names_no_cause() {
        let internal = Some((ErrorClass::ProviderInternal, ""));
        assert_eq!(
            known(500, internal, "CUDA out of memory"),
            Some((ErrorClass::ProviderInternal, crate::error::OUT_OF_MEMORY))
        );
        assert_eq!(known(500, internal, "oops"), internal);
        let blocked = Some((ErrorClass::ContentPolicy, BLOCKED));
        assert_eq!(known(400, blocked, "out of memory"), blocked);
        assert_eq!(known(400, None, "bad field"), None);
    }

    #[test]
    fn a_codes_words_stand_in_front_of_the_providers() {
        assert_eq!(before("", "busy"), "busy");
        assert_eq!(before("out of credit", ""), "out of credit");
        assert_eq!(
            before("out of credit", "add some"),
            "out of credit: add some"
        );
    }

    // A day of Google's limits ends at midnight in Los Angeles, on summer time
    // and off it, and on the days its clocks change.
    #[test]
    fn a_day_of_googles_limits_ends_at_midnight_in_los_angeles() {
        let until = |now: &str| until_googles_midnight(http_date(now).unwrap()).as_secs() / 60;
        // Midnight is 08:00 in winter and 07:00 in summer, in UTC.
        assert_eq!(until("Mon, 28 Dec 2026 07:30:00 GMT"), 30);
        assert_eq!(until("Mon, 28 Dec 2026 08:00:00 GMT"), 24 * 60);
        assert_eq!(until("Mon, 28 Dec 2026 23:00:00 GMT"), 9 * 60);
        assert_eq!(until("Wed, 01 Jul 2026 06:00:00 GMT"), 60);
        assert_eq!(until("Wed, 01 Jul 2026 07:30:00 GMT"), 23 * 60 + 30);
        // The day they go forward is an hour shorter, the day they go back an
        // hour longer.
        assert_eq!(until("Sun, 08 Mar 2026 08:00:00 GMT"), 23 * 60);
        assert_eq!(until("Sun, 01 Nov 2026 07:00:00 GMT"), 25 * 60);
    }
}
