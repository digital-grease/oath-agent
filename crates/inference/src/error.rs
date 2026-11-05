//! Normalized provider errors.
//!
//! The design fixes the class list, is emphatic that these are not
//! interchangeable: rate limits, overload, auth failure, context overflow,
//! unsupported parameters, invalid tool schema, refusals, and network failure
//! all mean different things and drive different fallback behaviour.

use serde::{Deserialize, Serialize};

/// Why a provider call did not produce a usable result.
///
/// Adapters map their vendor's errors onto exactly these classes. The router
/// then decides what to do; the adapter does not decide for it (an adapter
/// "should expose retryability classification but not independently perform
/// opaque unlimited retries").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ErrorClass {
    /// The caller is over its request or token rate.
    RateLimit,
    /// The plan of the account the call was made with reached its usage
    /// limit: not a rate to wait out, and not a credential refused.
    UsageLimit,
    /// The provider is at capacity.
    Overloaded,
    /// The credential was rejected.
    Authentication,
    /// The credential is valid but not permitted to do this.
    Authorization,
    /// The request exceeded the model's context window.
    ContextOverflow,
    /// The provider does not support a parameter that was sent.
    UnsupportedParameter,
    /// The request was malformed.
    InvalidRequest,
    /// A tool schema was rejected.
    InvalidToolSchema,
    /// The provider failed internally.
    ProviderInternal,
    /// The call did not reach the provider.
    Network,
    /// The call reached the provider but did not return in time.
    Timeout,
    /// The runtime cancelled the call.
    Cancelled,
    /// The model declined on safety grounds.
    ///
    /// And provider abstraction: a safety refusal is **semantically distinct**
    /// from an availability failure, and the router MUST NOT cycle through
    /// models to evade it.
    SafetyRefusal,
    /// The request violated the provider's content policy.
    ContentPolicy,
    /// The failure could not be classified.
    Unknown,
}

impl From<ErrorClass> for oath_core::inference::RetryReason {
    /// The persisted reason a retry records.
    ///
    /// One arm per class, so a class added here without a persisted reason
    /// fails to compile rather than being recorded as something it is not.
    /// Restates list, and the conformance check keeps the two equal.
    fn from(class: ErrorClass) -> Self {
        match class {
            ErrorClass::RateLimit => Self::RateLimit,
            ErrorClass::UsageLimit => Self::UsageLimit,
            ErrorClass::Overloaded => Self::Overloaded,
            ErrorClass::Authentication => Self::Authentication,
            ErrorClass::Authorization => Self::Authorization,
            ErrorClass::ContextOverflow => Self::ContextOverflow,
            ErrorClass::UnsupportedParameter => Self::UnsupportedParameter,
            ErrorClass::InvalidRequest => Self::InvalidRequest,
            ErrorClass::InvalidToolSchema => Self::InvalidToolSchema,
            ErrorClass::ProviderInternal => Self::ProviderInternal,
            ErrorClass::Network => Self::Network,
            ErrorClass::Timeout => Self::Timeout,
            ErrorClass::Cancelled => Self::Cancelled,
            ErrorClass::SafetyRefusal => Self::SafetyRefusal,
            ErrorClass::ContentPolicy => Self::ContentPolicy,
            ErrorClass::Unknown => Self::Unknown,
        }
    }
}

/// Whether retrying the same call could plausibly succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Retryability {
    /// Retrying the same route may work, usually after a delay.
    RetrySameRoute,
    /// The route is the problem; another deployment of the same model may work.
    TryAnotherDeployment,
    /// Nothing about routing will help; the request itself must change.
    ChangeTheRequest,
    /// The result is final and must be surfaced, not routed around.
    Terminal,
}

impl ErrorClass {
    /// What the router may do about this class.
    ///
    /// The design fixes the fallback preference order, treating a refusal as an
    /// availability failure. Encoding the mapping here means a future router
    /// cannot quietly get it wrong.
    #[must_use]
    pub const fn retryability(self) -> Retryability {
        match self {
            // The design treats overload and 5xx as one case — "retry with bounded
            // backoff, then failover" — so a provider's internal error belongs
            // here beside `Overloaded`, not two steps further down. A transient
            // 500 is the most common reason a live call fails; abandoning the
            // route on the first one is the unnecessary fallback to be measured.
            Self::RateLimit
            | Self::Overloaded
            | Self::ProviderInternal
            | Self::Network
            | Self::Timeout => Retryability::RetrySameRoute,
            // A credential problem is specific to the route's deployment, so
            // retrying the same route cannot help. Neither can a plan that
            // reached its limit, which no reset time is given for; where the
            // work may go instead is the router's to say.
            Self::Authentication | Self::Authorization | Self::UsageLimit => {
                Retryability::TryAnotherDeployment
            }
            Self::ContextOverflow
            | Self::UnsupportedParameter
            | Self::InvalidRequest
            | Self::InvalidToolSchema => Retryability::ChangeTheRequest,
            // A refusal and a policy block are answers, not outages. Routing
            // around them would be model-shopping for a different verdict.
            Self::SafetyRefusal | Self::ContentPolicy => Retryability::Terminal,
            // The runtime asked for this one; retrying would undo the decision.
            Self::Cancelled => Retryability::Terminal,
            // An unclassifiable failure gets the same treatment as an ambiguous
            // operation outcome: when the outcome is not understood, do not act
            // as if it were.
            Self::Unknown => Retryability::Terminal,
        }
    }

    /// Whether this class means the model declined rather than failed.
    #[must_use]
    pub const fn is_refusal(self) -> bool {
        matches!(self, Self::SafetyRefusal | Self::ContentPolicy)
    }

    /// Whether the context compiler should be consulted before changing routes.
    ///
    /// If safe compaction can satisfy the current model, prefer that over
    /// switching models purely because of context size.
    #[must_use]
    pub const fn prefers_compaction_over_rerouting(self) -> bool {
        matches!(self, Self::ContextOverflow)
    }
}

/// A normalized provider failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{class:?}: {message}")]
pub struct ProviderError {
    /// The normalized class.
    pub class: ErrorClass,
    /// A human-readable description. Never parsed for control flow.
    pub message: String,
    /// The provider's own error code, kept for diagnostics only.
    pub provider_code: Option<String>,
    /// How long the provider asked the caller to wait, in milliseconds.
    pub retry_after_ms: Option<u64>,
    /// What the provider billed for the call, when it answered before the
    /// answer was refused.
    ///
    /// A provider that returns a successful response the adapter cannot accept,
    /// such as one stopped at the context window, has still spent the tokens.
    /// Dropping them would let a turn's budget undercount what it really cost.
    /// Boxed because it is rare and every fallible inference call returns
    /// this error by value.
    pub usage: Option<Box<oath_core::inference::Usage>>,
    /// For a context overflow, how many input tokens the provider counted,
    /// where it said: what corrects the host's estimate of the route. Read by
    /// the adapter as it classifies the failure, so nothing parses
    /// [`Self::message`].
    pub reported_input_tokens: Option<u64>,
    /// Where the call's connection went, where it connected before it
    /// failed, as [`crate::contract::InferenceResult::reached`]: a provider
    /// that answered with an error was still reached there.
    pub reached: Option<oath_core::inference::PolicyTag>,
    /// For a [`ErrorClass::Timeout`], the bound a streamed answer passed
    /// when the provider went quiet, rather than its whole deadline: what the
    /// attempt chain retries once rather than twice. How long it waited is in
    /// [`Self::message`]; the bound alone is kept here, a byte, since this
    /// error is carried by value through the deepest futures a turn polls.
    pub stalled: Option<StreamBound>,
}

/// Which of a stream's two bounds it passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StreamBound {
    /// Nothing at all arrived after the response's head.
    FirstEvent,
    /// Nothing that carries the answer arrived since the last that did:
    /// comments and `ping` events do not count.
    Stall,
}

impl ProviderError {
    /// Build an error of `class`.
    #[must_use]
    pub fn new(class: ErrorClass, message: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
            provider_code: None,
            retry_after_ms: None,
            usage: None,
            reported_input_tokens: None,
            reached: None,
            stalled: None,
        }
    }

    /// Mark this timeout as a stream's stall past `bound`.
    #[must_use]
    pub const fn with_stall(mut self, bound: StreamBound) -> Self {
        self.stalled = Some(bound);
        self
    }

    /// Attach the usage the provider reported for the refused answer.
    #[must_use]
    pub fn with_usage(mut self, usage: oath_core::inference::Usage) -> Self {
        self.usage = Some(Box::new(usage));
        self
    }

    /// Attach the provider's own error code.
    #[must_use]
    pub fn with_provider_code(mut self, code: impl Into<String>) -> Self {
        self.provider_code = Some(code.into());
        self
    }

    /// Attach the input tokens the provider counted for an overflow.
    #[must_use]
    pub const fn with_reported_input_tokens(mut self, tokens: u64) -> Self {
        self.reported_input_tokens = Some(tokens);
        self
    }

    /// Attach where the call's connection went.
    #[must_use]
    pub const fn with_reached(mut self, reached: Option<oath_core::inference::PolicyTag>) -> Self {
        self.reached = reached;
        self
    }

    /// Attach a retry delay hint.
    #[must_use]
    pub fn with_retry_after_ms(mut self, ms: u64) -> Self {
        self.retry_after_ms = Some(ms);
        self
    }

    /// What the router may do about this failure.
    #[must_use]
    pub const fn retryability(&self) -> Retryability {
        self.class.retryability()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_safety_refusal_is_never_routed_around() {
        // A model safety refusal MUST NOT automatically trigger model cycling
        // to obtain a different answer.
        assert_eq!(
            ErrorClass::SafetyRefusal.retryability(),
            Retryability::Terminal
        );
        assert_eq!(
            ErrorClass::ContentPolicy.retryability(),
            Retryability::Terminal
        );
        assert!(ErrorClass::SafetyRefusal.is_refusal());
        assert!(!ErrorClass::Overloaded.is_refusal());
    }

    #[test]
    fn availability_failures_retry_before_they_reroute() {
        // The design prefers retrying the same route before changing anything.
        for class in [
            ErrorClass::RateLimit,
            ErrorClass::Overloaded,
            ErrorClass::Network,
        ] {
            assert_eq!(class.retryability(), Retryability::RetrySameRoute);
        }
    }

    #[test]
    fn context_overflow_consults_the_compiler_first() {
        assert!(ErrorClass::ContextOverflow.prefers_compaction_over_rerouting());
        assert_eq!(
            ErrorClass::ContextOverflow.retryability(),
            Retryability::ChangeTheRequest
        );
        assert!(!ErrorClass::RateLimit.prefers_compaction_over_rerouting());
    }

    #[test]
    fn an_unclassifiable_failure_is_terminal_rather_than_retried() {
        // Mirrors: when the outcome is not understood, do not act as if it
        // were.
        assert_eq!(ErrorClass::Unknown.retryability(), Retryability::Terminal);
    }

    #[test]
    fn the_class_list_matches_the_specification() {
        let json = serde_json::to_string(&ErrorClass::InvalidToolSchema).unwrap();
        assert_eq!(json, "\"INVALID_TOOL_SCHEMA\"");
    }
}
