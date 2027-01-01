//! Normalized provider errors.
//!
//! The design fixes the class list, is emphatic that these are not
//! interchangeable: rate limits, overload, auth failure, context overflow,
//! unsupported parameters, invalid tool schema, refusals, and network failure
//! all mean different things and drive different fallback behaviour.
//!
//! A model or endpoint its provider says does not exist is a class of its own,
//! [`ErrorClass::NotFound`]; a provider's words are read for an out-of-memory
//! and an output cap before any status table ([`class_by_words`]); and each
//! class has its one line of what to do next, [`next_step`], which every client
//! and the guide share.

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
    /// The account behind the credential cannot pay: it is out of credit, or
    /// at a limit on what it may spend. Neither a rate to wait out, though a
    /// provider answers it as one, nor a credential refused: it is put right
    /// at the provider, or by the month's end, with nothing said to the host.
    Billing,
    /// The request exceeded the model's context window.
    ContextOverflow,
    /// The provider does not support a parameter that was sent.
    UnsupportedParameter,
    /// The request was malformed.
    InvalidRequest,
    /// The provider said the model, or the endpoint, does not exist: a
    /// `404` from any adapter, and the Messages API's streamed
    /// `not_found_error`. The deployment's fault and often a passing one, a
    /// local server that has not loaded the model or a model being rolled out:
    /// the chain falls back, never retrying the route, and [`crate::health`]
    /// holds the deployment out for [`crate::health::NOT_FOUND_HOLD`].
    NotFound,
    /// A tool schema was rejected.
    InvalidToolSchema,
    /// The provider failed internally.
    ProviderInternal,
    /// The call's connection failed: never made, or lost before its answer
    /// was whole. [`ProviderError::billed`] says which, as far as it is
    /// known.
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
            ErrorClass::Billing => Self::Billing,
            ErrorClass::ContextOverflow => Self::ContextOverflow,
            ErrorClass::UnsupportedParameter => Self::UnsupportedParameter,
            ErrorClass::InvalidRequest => Self::InvalidRequest,
            ErrorClass::NotFound => Self::NotFound,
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
            //
            // A model or endpoint its provider says does not exist is the
            // deployment's, as a credential is: another deployment may serve
            // the model, and the same one would answer the same. An account
            // that cannot pay is the deployment's too, and another
            // deployment may be on another account.
            Self::Authentication
            | Self::Authorization
            | Self::Billing
            | Self::UsageLimit
            | Self::NotFound => Retryability::TryAnotherDeployment,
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

    /// The class's name spells it, `NOT_FOUND`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RateLimit => "RATE_LIMIT",
            Self::UsageLimit => "USAGE_LIMIT",
            Self::Overloaded => "OVERLOADED",
            Self::Authentication => "AUTHENTICATION",
            Self::Authorization => "AUTHORIZATION",
            Self::Billing => "BILLING",
            Self::ContextOverflow => "CONTEXT_OVERFLOW",
            Self::UnsupportedParameter => "UNSUPPORTED_PARAMETER",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::NotFound => "NOT_FOUND",
            Self::InvalidToolSchema => "INVALID_TOOL_SCHEMA",
            Self::ProviderInternal => "PROVIDER_INTERNAL",
            Self::Network => "NETWORK",
            Self::Timeout => "TIMEOUT",
            Self::Cancelled => "CANCELLED",
            Self::SafetyRefusal => "SAFETY_REFUSAL",
            Self::ContentPolicy => "CONTENT_POLICY",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// What a person can do next about a failure of `class` on `deployment`,
/// which serves `model` at `host`: one line, the one table every client and
/// the guide's troubleshooting page share. A command it names is one a person
/// runs; nothing here runs one.
#[must_use]
pub fn next_step(class: ErrorClass, deployment: &str, model: &str, host: Option<&str>) -> String {
    let probe = format!("`oath model probe {deployment}`");
    match class {
        ErrorClass::RateLimit => "wait, or add a deployment to fall back to".to_owned(),
        ErrorClass::UsageLimit => {
            "the plan's usage limit was reached: wait for it to reset, or add a deployment to \
             fall back to"
                .to_owned()
        }
        ErrorClass::Overloaded => {
            "the provider is busy: try again shortly, or add a deployment to fall back to"
                .to_owned()
        }
        ErrorClass::Authentication => {
            "check the credential: `oath model key status` shows its name \
                                       and where it is kept, and `oath model key set <name>` \
                                       gives a key anew"
                .to_owned()
        }
        ErrorClass::Authorization => "the account may not use this model".to_owned(),
        ErrorClass::Billing => {
            "the account is out of credit or at a limit on its spending: put it \
                                right with the provider, or add a deployment on another account"
                .to_owned()
        }
        ErrorClass::ContextOverflow => format!(
            "the context passed the model's window: check {deployment}'s context_limit, or add \
             a deployment with a larger one"
        ),
        ErrorClass::UnsupportedParameter => format!(
            "{deployment} does not take part of the request: check what models.toml declares \
             it can do, its output_limit among them"
        ),
        ErrorClass::InvalidRequest => {
            format!("the provider refused the request as malformed: {probe} checks what it takes")
        }
        ErrorClass::NotFound => format!(
            "the provider does not serve `{model}` at `{}`: `oath model discover {deployment}`",
            host.unwrap_or("its endpoint")
        ),
        ErrorClass::InvalidToolSchema => {
            format!("the provider refused a tool's schema: {probe} checks what it takes")
        }
        ErrorClass::ProviderInternal => "the provider failed on its side: try again".to_owned(),
        ErrorClass::Network => format!("is the server running? {probe}"),
        ErrorClass::Timeout => format!("the provider did not answer in time: {probe}"),
        ErrorClass::Cancelled => "the call was cancelled, and nothing is left to do".to_owned(),
        ErrorClass::SafetyRefusal => {
            "the model declined, and no other model is asked in its place".to_owned()
        }
        ErrorClass::ContentPolicy => "the provider's content policy blocked the request".to_owned(),
        ErrorClass::Unknown => format!("the provider's answer was not understood: {probe}"),
    }
}

/// The host of `endpoint`, as a turn's ending names an attempt's
/// (`TurnAttempt.endpoint_host`): never its scheme, port, path, query or user
/// part. Nothing for an endpoint that is no URL with a host, a scripted model's
/// file among them.
#[must_use]
pub fn endpoint_host(endpoint: &str) -> Option<String> {
    let uri: http::Uri = endpoint.parse().ok()?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return None;
    }
    let host = uri.host()?;
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    (!host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]_".contains(&b)))
    .then_some(host)
}

/// What a person is told of a `401` the provider sent no error with: a body
/// that is not the provider's error shape. A proxy or a gateway answering
/// for the endpoint, not the provider, is the likelier cause than the key,
/// so it is never "sign in again".
pub const REFUSED_WITHOUT_ANSWER: &str = "refused with no answer from the provider: a proxy \
     between here and the endpoint may be removing the credential";

/// What a person is told of a server that ran out of memory.
pub const OUT_OF_MEMORY: &str = "the server ran out of memory; a smaller context or batch may help";

/// What a person is told of a provider refusing the output a request asked
/// for.
pub const OUTPUT_CAP: &str = "the provider refused the output asked for; the deployment's \
     output_limit is likely more than the model allows";

/// Whether a provider's `message` says the server ran out of memory: a
/// failure to allocate or memory exhausted, whatever its status. Read before
/// any overflow pattern, so a prefill that ran out of memory is never taken for
/// a context that did not fit and never forces a checkpoint. `OOM` is matched
/// as a word, in capitals, so a `room` or a `zoom` is not one.
#[must_use]
pub fn says_out_of_memory(message: &str) -> bool {
    let lower = message.to_lowercase();
    [
        "out of memory",
        "failed to allocate",
        "cuda error",
        "memory exhausted",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase))
        || message
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == "OOM")
}

/// Whether a provider's `message` says the output a request asked for is
/// more than the model allows: `max_tokens must be less than` and its like, a
/// capability mismatch the call's deployment is excluded for, never an overflow
/// a checkpoint would cure.
///
/// **Provisional**, the wordings: the Messages API's, the Responses API's,
/// vLLM's and the Chat Completions format's own, as their errors read when
/// this was written; a wording not here falls to the adapter's status table.
#[must_use]
pub fn says_output_cap(message: &str) -> bool {
    let lower = message.to_lowercase();
    [
        "max_tokens must be less than",
        "max_tokens must be at most",
        "max_tokens must be <=",
        "max_completion_tokens must be less than",
        "'max_tokens' or 'max_completion_tokens' is too large",
        "max_tokens is too large",
        "maximum allowed number of output tokens",
        "'max_output_tokens': integer above maximum",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase))
}

/// The class a provider's words give a failure of HTTP `status`, before its
/// status table is read, and what the person is told in front of the
/// provider's words: out of memory first, whatever the status, then an
/// output cap. A `429` is a rate whatever it says, a tokens-per-minute limit
/// among them, so its words are not read here.
#[must_use]
pub fn class_by_words(status: u16, message: &str) -> Option<(ErrorClass, &'static str)> {
    if status == 429 || (200..300).contains(&status) {
        return None;
    }
    if says_out_of_memory(message) {
        return Some((ErrorClass::ProviderInternal, OUT_OF_MEMORY));
    }
    if (400..500).contains(&status) && says_output_cap(message) {
        return Some((ErrorClass::UnsupportedParameter, OUTPUT_CAP));
    }
    None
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
    /// Whether the provider said to try the call again at all, where it did:
    /// `false` stops the route's retries though a wait came with it, and
    /// `true` allows one a class of its own would not, never of a refusal.
    pub should_retry: Option<bool>,
    /// What the provider said beside, where it said any: boxed because it is
    /// rare and every fallible inference call returns this error by value.
    pub said: Option<Box<Said>>,
    /// What the provider billed for the call, when it answered before the
    /// answer was refused.
    ///
    /// A provider that returns a successful response the adapter cannot accept,
    /// such as one stopped at the context window, has still spent the tokens.
    /// Dropping them would let a turn's budget undercount what it really cost.
    /// Boxed because it is rare and every fallible inference call returns
    /// this error by value.
    pub usage: Option<Box<oath_core::inference::Usage>>,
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
    /// What is known of what the provider billed for the call: what a turn
    /// charges its budget for a call that failed. [`Billed::Unknown`] unless
    /// whoever made the error knew better, so a failure no one placed is
    /// charged rather than free.
    pub billed: Billed,
}

/// What a provider said beside the failure itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Said {
    /// The part of the request that was wrong, `input[3].encrypted_content`:
    /// read by the adapter that sent it.
    pub param: Option<String>,
    /// What was left of its limits as it refused the call.
    pub allowances: Vec<crate::allowance::Allowance>,
    /// For [`ErrorClass::Billing`], when access returns.
    pub resumes_at: Option<oath_core::time::Timestamp>,
    /// For a context overflow, how many input tokens the provider counted,
    /// where it said: what corrects the host's estimate of the route. Read by
    /// the adapter as it classifies the failure, so nothing parses
    /// [`ProviderError::message`].
    pub counted_input_tokens: Option<u64>,
    /// What had arrived of the answer, where some had: a stream lost before
    /// its end, or an answer that filled its model's window.
    pub arrived: Option<crate::contract::Arrived>,
}

/// What is known of what a provider billed for a call that failed.
///
/// Kept beside the [`ErrorClass`], never folded into it: routing, health and
/// retry read the class, and one class is billed either way. `NETWORK` is a
/// connection never made and a stream cut off mid-answer alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Billed {
    /// The provider answered, and [`ProviderError::usage`] is what it billed,
    /// nothing where it reported none: an error status, which no provider
    /// bills, or an answer that arrived whole and was refused.
    Reported,
    /// The request never left the host: refused before it was sent, or a
    /// connection never made. Nothing was billed.
    NotSent,
    /// The request was sent, or may have been, and its answer was lost, cut
    /// short, stalled, timed out or cancelled: the provider may have billed
    /// more than [`ProviderError::usage`] says, up to the most the call could
    /// cost.
    Unknown,
}

impl From<Billed> for oath_core::inference::Billing {
    /// What a failed call's record says of its billing: an unknown billing
    /// is billed at most what the call was admitted.
    fn from(billed: Billed) -> Self {
        match billed {
            Billed::Reported => Self::Reported,
            Billed::NotSent => Self::NotSent,
            Billed::Unknown => Self::AtMost,
        }
    }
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
    /// Build an error of `class`, its `message` passed through the secret
    /// gate's [`oath_core::secret::redact`]: a provider's words may echo the
    /// key it was sent, or another, and every adapter takes them from the
    /// provider here, so no caller that records, logs or shows a failure
    /// can forget. A value of no known shape is the host's to scrub:
    /// `oath-runtime` passes what it takes from an adapter through the scrubber
    /// of what its resolver handed out.
    #[must_use]
    pub fn new(class: ErrorClass, message: impl Into<String>) -> Self {
        let message = message.into();
        let message = match oath_core::secret::redact(&message) {
            std::borrow::Cow::Borrowed(_) => message,
            std::borrow::Cow::Owned(redacted) => redacted,
        };
        Self {
            class,
            message,
            provider_code: None,
            retry_after_ms: None,
            should_retry: None,
            said: None,
            usage: None,
            reached: None,
            stalled: None,
            billed: Billed::Unknown,
        }
    }

    /// Mark this as a failure before the request left the host, which
    /// nothing was billed for.
    #[must_use]
    pub const fn not_sent(mut self) -> Self {
        self.billed = Billed::NotSent;
        self
    }

    /// Mark this as the provider's answer, which billed what
    /// [`Self::usage`] says, or nothing.
    #[must_use]
    pub const fn reported(mut self) -> Self {
        self.billed = Billed::Reported;
        self
    }

    /// Mark what is known of what this call was billed.
    #[must_use]
    pub const fn with_billed(mut self, billed: Billed) -> Self {
        self.billed = billed;
        self
    }

    /// Mark this timeout as a stream's stall past `bound`.
    #[must_use]
    pub const fn with_stall(mut self, bound: StreamBound) -> Self {
        self.stalled = Some(bound);
        self
    }

    /// An answer its model wrote so badly that its provider gave none of it: worth
    /// asking for again, and no fault of the deployment's, whose health it says
    /// nothing of.
    #[must_use]
    pub fn written_badly(message: impl Into<String>) -> Self {
        let mut error = Self::new(ErrorClass::Unknown, message);
        error.should_retry = Some(true);
        error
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

    /// What it said beside, made where it said nothing yet.
    pub(crate) fn beside(&mut self) -> &mut Said {
        self.said.get_or_insert_with(Box::default)
    }

    /// The part of the request the provider named as wrong.
    #[must_use]
    pub fn param(&self) -> Option<&str> {
        self.said.as_ref()?.param.as_deref()
    }

    /// What the provider said was left of its limits.
    #[must_use]
    pub fn allowances(&self) -> &[crate::allowance::Allowance] {
        self.said
            .as_ref()
            .map_or(&[], |said| said.allowances.as_slice())
    }

    /// For a context overflow, how many input tokens the provider counted.
    #[must_use]
    pub fn reported_input_tokens(&self) -> Option<u64> {
        self.said.as_ref()?.counted_input_tokens
    }

    /// When the provider said access returns.
    #[must_use]
    pub fn resumes_at(&self) -> Option<oath_core::time::Timestamp> {
        self.said.as_ref()?.resumes_at
    }

    /// What had arrived of the answer before it was lost.
    #[must_use]
    pub fn arrived(&self) -> Option<&crate::contract::Arrived> {
        self.said.as_ref()?.arrived.as_ref()
    }

    /// Attach what had arrived of the answer, where anything had.
    #[must_use]
    pub fn with_arrived(mut self, arrived: Option<crate::contract::Arrived>) -> Self {
        if arrived.is_some() {
            self.beside().arrived = arrived;
        }
        self
    }

    /// Attach the part of the request the provider named, where it named one.
    #[must_use]
    pub fn with_provider_param(mut self, param: &serde_json::Value) -> Self {
        if let Some(param) = param.as_str().filter(|param| !param.is_empty()) {
            self.beside().param = Some(crate::wire::bounded(param));
        }
        self
    }

    /// Attach the input tokens the provider counted for an overflow.
    #[must_use]
    pub fn with_reported_input_tokens(mut self, tokens: u64) -> Self {
        self.beside().counted_input_tokens = Some(tokens);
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

    /// Attach when the provider said access returns.
    #[must_use]
    pub fn with_resumes_at(mut self, at: Option<oath_core::time::Timestamp>) -> Self {
        if at.is_some() {
            self.beside().resumes_at = at;
        }
        self
    }

    /// Attach whether the provider said to try again.
    #[must_use]
    pub const fn with_should_retry(mut self, retry: bool) -> Self {
        self.should_retry = Some(retry);
        self
    }

    /// What the router may do about this failure: its class's, but for what
    /// the provider said of trying again. A call it said not to retry is the
    /// route's no more, and one it said to retry is retried where its class
    /// would have ended the chain for want of knowing better: a refusal, a
    /// policy block and a cancellation are known, and stay final.
    #[must_use]
    pub const fn retryability(&self) -> Retryability {
        match (self.should_retry, self.class.retryability()) {
            (Some(false), Retryability::RetrySameRoute) => Retryability::TryAnotherDeployment,
            (Some(true), Retryability::Terminal) if matches!(self.class, ErrorClass::Unknown) => {
                Retryability::RetrySameRoute
            }
            // Refused for something its adapter now knows of: a schema its
            // provider would not hold to, routed as such.
            (Some(true), _) if matches!(self.class, ErrorClass::UnsupportedParameter) => {
                Retryability::RetrySameRoute
            }
            (_, by_class) => by_class,
        }
    }
}

/// How many characters of a body [`not_json`] quotes.
///
/// **Provisional**: enough to tell an HTML page, an event stream and an
/// error object apart, and short enough for one line.
pub(crate) const BODY_EXCERPT_CHARS: usize = 160;

/// A response its adapter could not read as JSON, said with what came back,
/// as OpenAI asks of a plan's route and as every route deserves: its HTTP
/// status, its content type, the request id it names, and its body's first
/// [`BODY_EXCERPT_CHARS`] characters revealed on one line
/// ([`oath_core::text::reveal`]), the whole redacted as every provider error
/// is ([`ProviderError::new`]). Without them a failure the provider would
/// explain reads only as "not JSON".
pub(crate) fn not_json(
    response: &crate::http::HttpResponse,
    request_id: Option<&str>,
    error: &serde_json::Error,
) -> ProviderError {
    let text = String::from_utf8_lossy(&response.body);
    let mut began: String = text.trim_start().chars().take(BODY_EXCERPT_CHARS).collect();
    if text.trim_start().chars().count() > BODY_EXCERPT_CHARS {
        began.push_str("...");
    }
    let began = oath_core::text::reveal(&began).into_owned();
    ProviderError::new(
        ErrorClass::Unknown,
        format!(
            "the response is not JSON ({error}): HTTP {}, content type {}{}; {}",
            response.status,
            response.header("content-type").unwrap_or("none"),
            request_id
                .map(|id| format!(", request {id}"))
                .unwrap_or_default(),
            if began.is_empty() {
                "its body is empty".to_owned()
            } else {
                format!("it began: {began}")
            },
        ),
    )
    // An error status is not billed; a success that cannot be read may have
    // been.
    .with_billed(if (200..300).contains(&response.status) {
        Billed::Unknown
    } else {
        Billed::Reported
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answered(content_type: Option<&str>, body: &[u8]) -> crate::http::HttpResponse {
        let mut headers = vec![("x-request-id".to_owned(), "req_123".to_owned())];
        if let Some(kind) = content_type {
            headers.push(("content-type".to_owned(), kind.to_owned()));
        }
        crate::http::HttpResponse {
            status: 200,
            headers,
            body: body.to_vec(),
            peer: None,
        }
    }

    fn not_json_of(response: &crate::http::HttpResponse) -> ProviderError {
        let error = serde_json::from_slice::<serde_json::Value>(&response.body).unwrap_err();
        not_json(response, response.header("x-request-id"), &error)
    }

    // OpenAI's errors guidance for a plan's route: keep the status, the
    // body's shape and the request's id. A body that is not JSON says all
    // three, and how it began, so the failure can be told apart.
    #[test]
    fn a_response_that_is_not_json_says_its_status_type_request_and_how_it_began() {
        let error = not_json_of(&answered(
            Some("text/html; charset=utf-8"),
            b"<!DOCTYPE html><title>Just a moment</title>",
        ));
        assert_eq!(error.class, ErrorClass::Unknown);
        let said = error.message.as_str();
        assert!(said.starts_with("the response is not JSON ("), "{said}");
        assert!(said.contains("HTTP 200"), "{said}");
        assert!(
            said.contains("content type text/html; charset=utf-8"),
            "{said}"
        );
        assert!(said.contains("request req_123"), "{said}");
        assert!(
            said.contains("it began: <!DOCTYPE html><title>Just a moment</title>"),
            "{said}"
        );
    }

    #[test]
    fn a_body_that_is_not_json_is_quoted_on_one_line_bounded_and_redacted() {
        // A key's run holds a digit, as the secret gate requires of one.
        let key = format!("sk-proj-{}", "Ab3".repeat(14));
        let body = format!(
            "event: response.created\ndata: {{\"key\": \"{key}\"}}\n{}",
            "x".repeat(400)
        );
        let said = not_json_of(&answered(None, body.as_bytes())).message;
        assert!(said.contains("content type none"), "{said}");
        assert!(
            said.contains("it began: event: response.created\\ndata: "),
            "{said}"
        );
        assert!(!said.contains(&key), "{said}");
        assert!(!said.contains('\n'), "{said}");
        assert!(said.ends_with("..."), "{said}");
        assert!(said.len() < 400, "{said}");
    }

    #[test]
    fn an_empty_body_is_said_to_be_empty() {
        let said = not_json_of(&answered(Some("application/json"), b"")).message;
        assert!(said.contains("its body is empty"), "{said}");
    }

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

    // A model or endpoint that does not exist falls back, never retrying its
    // route, and is persisted as itself.
    #[test]
    fn a_missing_model_falls_back_and_is_recorded_as_itself() {
        assert_eq!(
            ErrorClass::NotFound.retryability(),
            Retryability::TryAnotherDeployment
        );
        assert_eq!(
            oath_core::inference::RetryReason::from(ErrorClass::NotFound),
            oath_core::inference::RetryReason::NotFound
        );
        assert_eq!(
            serde_json::to_value(ErrorClass::NotFound).unwrap(),
            ErrorClass::NotFound.as_str()
        );
        assert!(!ErrorClass::NotFound.prefers_compaction_over_rerouting());
    }

    // Every class has its one line, and the lines settles say what it settles.
    #[test]
    fn every_class_has_a_next_step_of_its_own() {
        let all = [
            ErrorClass::RateLimit,
            ErrorClass::UsageLimit,
            ErrorClass::Overloaded,
            ErrorClass::Authentication,
            ErrorClass::Authorization,
            ErrorClass::Billing,
            ErrorClass::ContextOverflow,
            ErrorClass::UnsupportedParameter,
            ErrorClass::InvalidRequest,
            ErrorClass::NotFound,
            ErrorClass::InvalidToolSchema,
            ErrorClass::ProviderInternal,
            ErrorClass::Network,
            ErrorClass::Timeout,
            ErrorClass::Cancelled,
            ErrorClass::SafetyRefusal,
            ErrorClass::ContentPolicy,
            ErrorClass::Unknown,
        ];
        let steps: std::collections::BTreeSet<String> = all
            .iter()
            .map(|class| next_step(*class, "box", "qwen3", Some("127.0.0.1")))
            .collect();
        assert_eq!(steps.len(), all.len(), "each class says its own");
        assert!(
            steps.iter().all(|step| !step.contains('\n')),
            "one line each"
        );
        assert_eq!(
            next_step(ErrorClass::Authentication, "box", "m", None),
            "check the credential: `oath model key status` shows its name and where it is kept, \
             and `oath model key set <name>` gives a key anew"
        );
        assert_eq!(
            next_step(ErrorClass::NotFound, "box", "qwen3", Some("127.0.0.1")),
            "the provider does not serve `qwen3` at `127.0.0.1`: `oath model discover box`"
        );
        assert_eq!(
            next_step(ErrorClass::Network, "box", "m", None),
            "is the server running? `oath model probe box`"
        );
        assert_eq!(
            next_step(ErrorClass::RateLimit, "box", "m", None),
            "wait, or add a deployment to fall back to"
        );
    }

    // An attempt names its endpoint's host alone.
    #[test]
    fn an_endpoints_host_is_named_without_its_path_port_or_credential() {
        for (endpoint, host) in [
            (
                "https://api.anthropic.com/v1/messages",
                Some("api.anthropic.com"),
            ),
            (
                "http://127.0.0.1:8080/v1/chat/completions?key=x",
                Some("127.0.0.1"),
            ),
            (
                "https://user:secret@example.test:443/v1",
                Some("example.test"),
            ),
            ("http://[::1]:11434/v1", Some("[::1]")),
            ("ftp://example.test/models", None),
            ("http://a!b.test/v1", None),
            ("/home/me/script.json", None),
            ("file:///etc/passwd", None),
            ("", None),
        ] {
            assert_eq!(endpoint_host(endpoint).as_deref(), host, "{endpoint}");
        }
    }

    // Out of memory is read first and whatever the status, a `429` is a rate
    // whatever it says, and an output cap is the request's parameter, never an
    // overflow.
    #[test]
    fn a_providers_words_class_memory_and_an_output_cap_before_its_status() {
        assert_eq!(
            class_by_words(400, "CUDA out of memory. Tried to allocate 2.00 GiB").map(|c| c.0),
            Some(ErrorClass::ProviderInternal)
        );
        assert_eq!(
            class_by_words(500, "llama_decode: failed to allocate KV cache").map(|c| c.0),
            Some(ErrorClass::ProviderInternal)
        );
        assert_eq!(
            class_by_words(503, "worker OOM while prefilling").map(|c| c.0),
            Some(ErrorClass::ProviderInternal)
        );
        assert_eq!(
            class_by_words(400, "the room is full"),
            None,
            "a word, not letters"
        );
        assert_eq!(
            class_by_words(429, "out of memory"),
            None,
            "a rate is a rate"
        );
        assert_eq!(class_by_words(429, "too many tokens per minute"), None);
        assert_eq!(
            class_by_words(400, "max_tokens must be less than or equal to 4096").map(|c| c.0),
            Some(ErrorClass::UnsupportedParameter)
        );
        assert_eq!(
            class_by_words(500, "max_tokens must be less than 4096"),
            None
        );
        assert_eq!(class_by_words(200, "out of memory"), None);
        assert_eq!(class_by_words(400, "prompt is too long"), None);
    }

    #[test]
    fn the_class_list_matches_the_specification() {
        let json = serde_json::to_string(&ErrorClass::InvalidToolSchema).unwrap();
        assert_eq!(json, "\"INVALID_TOOL_SCHEMA\"");
    }

    // A key a provider's words echo is redacted as the failure is built, so no
    // record, log line or screen made from it holds the key; words with nothing
    // to redact are kept as they were.
    #[test]
    fn a_providers_words_never_carry_a_key_it_echoed() {
        let key = [
            "sk-ant-api03-",
            "errorEcho7f3a9b2c4d5e6f70819293a4b5c6d7e8f9",
        ]
        .concat();
        let error = ProviderError::new(
            ErrorClass::Authentication,
            format!("invalid x-api-key: {key} (401)"),
        );
        assert!(!error.message.contains(&key), "{}", error.message);
        assert!(!error.message.contains("errorEcho"), "{}", error.message);
        assert!(
            error
                .message
                .starts_with("invalid x-api-key: [secret redacted: "),
            "{}",
            error.message
        );
        assert!(error.message.ends_with("] (401)"), "{}", error.message);
        assert_eq!(
            ProviderError::new(ErrorClass::RateLimit, "slow down").message,
            "slow down"
        );
    }
}
