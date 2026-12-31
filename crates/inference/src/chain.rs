//! The attempt chain an invocation's failures form, and what each failure
//! leads.
//!
//! Pure: [`Chain::after`] says what to do next, and the caller waits, routes
//! and records. Every attempt is its own invocation under its own route
//! decision, so the chain has no retry hidden inside a call: an adapter
//! classifies, and this decides.
//!
//! ```text
//! a failure's class      what follows
//! availability           the same route again, after a backoff or the
//!                        provider's hint; twice, then the next step
//! credential rejected    never the same route; the next step
//! a model or endpoint    never the same route; the next step, the
//!   not found            deployment held out by its health
//! a parameter or a tool  never the same route, which would repeat it; the
//!   schema rejected      deployment is out of the chain; the next step
//! an account that        never the same route; the next step
//!   cannot pay
//! a stalled stream       the same route again once, then the next step
//! a context overflow     the caller compacts first; one that
//!                        reaches the chain gives the route up for a larger
//! anything else          the chain stops: a refusal is an answer, a wrong
//!                        request is wrong anywhere, and an unknown failure
//!                        is not guessed at
//! ```
//!
//! What the provider itself says of trying again comes before its class: a call
//! it said not to retry gives the route up, and one it said to retry is retried
//! where nothing better was known ([`crate::error::ProviderError::retryability`]).
//!
//! The steps after a route is given up are: the failed route's model on another
//! deployment of its provider, then through another provider, then any model
//! meeting the same requirements and the workload's minimum quality, and below
//! that minimum only where policy permits a degraded fallback and a minimum is
//! configured.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use oath_core::ids::{DeploymentId, ModelId};
use oath_core::inference::{FallbackStep, ProviderKind};

use crate::error::{ErrorClass, Retryability};

/// The most invocations one chain makes, its first included.
///
/// **Provisional**: enough for a route's own two retries and a step to each of
/// three others, and few enough that a turn whose every route fails says so
/// within a minute or two rather than burning its budget on attempts.
pub const MAX_ATTEMPTS: u32 = 6;

/// How many times a failed route is tried again before the chain moves on.
/// **Provisional**.
pub const SAME_ROUTE_RETRIES: u32 = 2;

/// How many times a route whose stream stalled is tried again before the
/// chain moves on.
///
/// **Provisional**: a route that stalled twice in a row is the route's
/// trouble, and a stall already cost a bound's wait, so a turn is held at
/// most two bounds before the chain moves. The chain's other timeouts keep
/// [`SAME_ROUTE_RETRIES`].
pub const STALL_RETRIES: u32 = 1;

/// How long a chain waits before trying a route again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryTiming {
    /// The wait before each retry of the same route, in order.
    pub backoff: [Duration; SAME_ROUTE_RETRIES as usize],
    /// The longest a provider's hint is waited for. A longer hint sends the
    /// chain to its next step instead.
    pub longest_wait: Duration,
    /// The longest a turn with no other route waits for a limit to pass,
    /// altogether, where its person set one, nothing for one that never waits
    /// so; none for as long as its provider says.
    pub patience: Option<Duration>,
}

impl Default for RetryTiming {
    /// **Provisional**: one second, then four, and a hint honoured up to thirty
    /// seconds. Short enough that a person watching a turn sees it continue,
    /// and long enough to outlast a moment's overload.
    fn default() -> Self {
        Self {
            backoff: [Duration::from_secs(1), Duration::from_secs(4)],
            longest_wait: Duration::from_secs(30),
            patience: None,
        }
    }
}

/// A route that failed an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailedRoute {
    /// Its deployment.
    pub deployment_id: DeploymentId,
    /// Its model.
    pub model_id: ModelId,
    /// Its provider.
    pub provider: ProviderKind,
}

/// What a chain does after a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Try the same route again after waiting this long.
    Retry {
        /// How long.
        wait: Duration,
    },
    /// Give the route up, and route again from the first fallback step.
    Fallback,
    /// Stop: no attempt would help, or the chain is spent.
    Stop(Stopped),
}

/// Why a chain stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// The class is terminal.
    Terminal,
    /// [`MAX_ATTEMPTS`] invocations were made.
    Spent,
}

/// One invocation's attempts.
#[derive(Debug, Clone, Default)]
pub struct Chain {
    attempts: u32,
    retries: BTreeMap<DeploymentId, u32>,
    given_up: Vec<DeploymentId>,
    failed: Option<FailedRoute>,
    /// Whether the next attempt tries the failed route again.
    retrying: bool,
}

impl Chain {
    /// A chain with nothing attempted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A chain whose first `attempts` invocations failed before it began,
    /// each met by compacting the context rather than by the chain: they
    /// are attempts all the same, and count toward [`MAX_ATTEMPTS`].
    #[must_use]
    pub fn after_compactions(attempts: u32) -> Self {
        Self {
            attempts,
            ..Self::default()
        }
    }

    /// Count an attempt the chain did not decide on, an overflow met by
    /// compacting the context. Says whether another attempt may follow.
    pub fn count_compaction(&mut self) -> bool {
        self.attempts = self.attempts.saturating_add(1);
        self.attempts < MAX_ATTEMPTS
    }

    /// How many attempts failed.
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    /// The routes given up, which no later step of the chain routes to.
    #[must_use]
    pub fn given_up(&self) -> &[DeploymentId] {
        &self.given_up
    }

    /// The route that failed last, if one did.
    #[must_use]
    pub const fn failed(&self) -> Option<FailedRoute> {
        self.failed
    }

    /// The steps the next attempt routes through, in order: the failed
    /// route again where the chain retries it, then fallback steps, the fifth
    /// only where [`steps`] admits it. A step that finds no route gives way to
    /// the next.
    #[must_use]
    pub fn next_steps(
        &self,
        degraded_permitted: bool,
        has_minimum: bool,
    ) -> VecDeque<FallbackStep> {
        let mut next: VecDeque<_> = steps(degraded_permitted, has_minimum).into();
        if self.retrying {
            next.push_front(FallbackStep::SameRoute);
        }
        next
    }

    /// What a decision at `step` is restricted to: the step, and the route
    /// that failed last. Nothing before a failure.
    #[must_use]
    pub fn fallback(&self, step: FallbackStep) -> Option<crate::routing::Fallback> {
        self.failed.map(|failed| crate::routing::Fallback {
            step,
            deployment_id: failed.deployment_id,
            model_id: failed.model_id,
            provider: failed.provider,
        })
    }

    /// Give `deployment` up without another attempt: its retry could not be
    /// routed, its health having closed it.
    pub fn give_up(&mut self, deployment: DeploymentId) {
        if !self.given_up.contains(&deployment) {
            self.given_up.push(deployment);
        }
    }

    /// Record that `route` failed with `class`, with the provider's hint,
    /// and say what follows.
    pub fn after(
        &mut self,
        route: FailedRoute,
        class: ErrorClass,
        retry_after_ms: Option<u64>,
        timing: RetryTiming,
    ) -> Next {
        self.after_with(
            route,
            (class, class.retryability()),
            retry_after_ms,
            false,
            timing,
        )
    }

    /// Record that `route` failed with `error`, and say what follows: as
    /// [`Self::after`], a stalled stream retried on its route once rather
    /// than twice ([`STALL_RETRIES`]).
    pub fn after_error(
        &mut self,
        route: FailedRoute,
        error: &crate::error::ProviderError,
        timing: RetryTiming,
    ) -> Next {
        self.after_with(
            route,
            (error.class, error.retryability()),
            error.retry_after_ms,
            error.stalled.is_some(),
            timing,
        )
    }

    fn after_with(
        &mut self,
        route: FailedRoute,
        failure: (ErrorClass, Retryability),
        retry_after_ms: Option<u64>,
        stalled: bool,
        timing: RetryTiming,
    ) -> Next {
        self.attempts = self.attempts.saturating_add(1);
        self.failed = Some(route);
        let next = match failure {
            (_, Retryability::RetrySameRoute) => {
                let retries = self.retries.entry(route.deployment_id).or_default();
                let hint = retry_after_ms.map(Duration::from_millis);
                let allowed = if stalled {
                    STALL_RETRIES
                } else {
                    SAME_ROUTE_RETRIES
                };
                match timing.backoff.get(*retries as usize) {
                    Some(_) if *retries >= allowed => Next::Fallback,
                    Some(backoff) if hint.is_none_or(|h| h <= timing.longest_wait) => {
                        *retries += 1;
                        Next::Retry {
                            wait: hint.map_or(*backoff, |h| h.max(*backoff)),
                        }
                    }
                    _ => Next::Fallback,
                }
            }
            (_, Retryability::TryAnotherDeployment)
            | (
                ErrorClass::UnsupportedParameter
                | ErrorClass::InvalidToolSchema
                | ErrorClass::ContextOverflow,
                Retryability::ChangeTheRequest,
            ) => Next::Fallback,
            _ => Next::Stop(Stopped::Terminal),
        };
        if next == Next::Fallback && !self.given_up.contains(&route.deployment_id) {
            self.given_up.push(route.deployment_id);
        }
        let next = match next {
            Next::Stop(_) => next,
            _ if self.attempts >= MAX_ATTEMPTS => Next::Stop(Stopped::Spent),
            _ => next,
        };
        self.retrying = matches!(next, Next::Retry { .. });
        next
    }
}

/// The fallback steps a chain routes through after giving a route up, order:
/// the fifth only where it is permitted and the workload has a minimum to fall
/// below.
#[must_use]
pub fn steps(degraded_permitted: bool, has_minimum: bool) -> Vec<FallbackStep> {
    let mut steps = vec![
        FallbackStep::SameModelDeployment,
        FallbackStep::SameModelProvider,
        FallbackStep::CompatibleModel,
    ];
    if degraded_permitted && has_minimum {
        steps.push(FallbackStep::DegradedModel);
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> FailedRoute {
        FailedRoute {
            deployment_id: DeploymentId::generate(),
            model_id: ModelId::generate(),
            provider: ProviderKind::Anthropic,
        }
    }

    // An availability failure retries the same route twice, one second then
    // four, honouring a longer hint, then gives it up.
    #[test]
    fn an_availability_failure_retries_its_route_twice_then_falls_back() {
        let timing = RetryTiming::default();
        let mut chain = Chain::new();
        let failed = route();
        assert_eq!(
            chain.after(failed, ErrorClass::Overloaded, None, timing),
            Next::Retry {
                wait: Duration::from_secs(1)
            }
        );
        assert_eq!(
            chain.after(failed, ErrorClass::Timeout, Some(10_000), timing),
            Next::Retry {
                wait: Duration::from_secs(10)
            },
            "the longer hint"
        );
        assert_eq!(
            chain.after(failed, ErrorClass::Network, None, timing),
            Next::Fallback
        );
        assert_eq!(chain.given_up(), [failed.deployment_id]);
    }

    // A stream that stalled is retried on its route once, then the chain moves
    // on, where any other timeout is retried twice.
    #[test]
    fn a_stalled_stream_retries_its_route_once_then_falls_back() {
        let timing = RetryTiming::default();
        let stalled = crate::error::ProviderError::new(ErrorClass::Timeout, "quiet")
            .with_stall(crate::error::StreamBound::Stall);
        let mut chain = Chain::new();
        let failed = route();
        assert!(matches!(
            chain.after_error(failed, &stalled, timing),
            Next::Retry { .. }
        ));
        assert_eq!(chain.after_error(failed, &stalled, timing), Next::Fallback);
        assert_eq!(chain.given_up(), [failed.deployment_id]);

        let timeout = crate::error::ProviderError::new(ErrorClass::Timeout, "slow");
        let mut chain = Chain::new();
        assert!(matches!(
            chain.after_error(failed, &timeout, timing),
            Next::Retry { .. }
        ));
        assert!(
            matches!(
                chain.after_error(failed, &timeout, timing),
                Next::Retry { .. }
            ),
            "another timeout keeps its second retry"
        );
        assert_eq!(chain.after_error(failed, &timeout, timing), Next::Fallback);
    }

    // A hint longer than the chain waits sends it to the next step rather than
    // holding the turn.
    #[test]
    fn a_hint_longer_than_the_chain_waits_falls_back_at_once() {
        let mut chain = Chain::new();
        assert_eq!(
            chain.after(
                route(),
                ErrorClass::RateLimit,
                Some(31_000),
                RetryTiming::default()
            ),
            Next::Fallback
        );
    }

    // A refusal, a wrong request and an unknown failure stop the chain; a
    // rejected credential, parameter or tool schema never retries its route,
    // nor does an overflow its caller could not compact away.
    #[test]
    fn each_class_leads_where_the_table_says() {
        let timing = RetryTiming::default();
        for class in [
            ErrorClass::SafetyRefusal,
            ErrorClass::ContentPolicy,
            ErrorClass::InvalidRequest,
            ErrorClass::Cancelled,
            ErrorClass::Unknown,
        ] {
            assert_eq!(
                Chain::new().after(route(), class, None, timing),
                Next::Stop(Stopped::Terminal),
                "{class:?}"
            );
        }
        for class in [
            ErrorClass::Authentication,
            ErrorClass::Authorization,
            ErrorClass::Billing,
            ErrorClass::NotFound,
            ErrorClass::UnsupportedParameter,
            ErrorClass::InvalidToolSchema,
            ErrorClass::ContextOverflow,
        ] {
            assert_eq!(
                Chain::new().after(route(), class, None, timing),
                Next::Fallback,
                "{class:?}"
            );
        }
    }

    // What the provider says of trying again: a rate it said not to retry gives
    // the route up at once, though a wait came with it; an unknown failure it
    // said to retry is retried; and a refusal is final whatever it said.
    #[test]
    fn a_provider_saying_whether_to_retry_is_obeyed_but_never_over_a_refusal() {
        use crate::error::ProviderError;
        let timing = RetryTiming::default();
        let after = |error: ProviderError| Chain::new().after_error(route(), &error, timing);
        assert_eq!(
            after(
                ProviderError::new(ErrorClass::RateLimit, "no")
                    .with_retry_after_ms(1_000)
                    .with_should_retry(false)
            ),
            Next::Fallback
        );
        assert!(matches!(
            after(ProviderError::new(ErrorClass::Unknown, "a conflict").with_should_retry(true)),
            Next::Retry { .. }
        ));
        for class in [
            ErrorClass::SafetyRefusal,
            ErrorClass::ContentPolicy,
            ErrorClass::Cancelled,
            ErrorClass::InvalidRequest,
        ] {
            assert_eq!(
                after(ProviderError::new(class, "no").with_should_retry(true)),
                Next::Stop(Stopped::Terminal),
                "{class:?}"
            );
        }
    }

    // A chain makes at most six invocations.
    #[test]
    fn an_overflow_met_by_compacting_counts_toward_the_six() {
        // The invocation an overflow ended is an attempt, though compaction
        // rather than the chain met it, so a chain that began after one makes
        // five more at most.
        let timing = RetryTiming::default();
        let mut chain = Chain::after_compactions(1);
        let mut made = 1;
        loop {
            made += 1;
            match chain.after(route(), ErrorClass::Overloaded, None, timing) {
                Next::Stop(Stopped::Spent) => break,
                Next::Stop(other) => panic!("{other:?}"),
                _ => {}
            }
        }
        assert_eq!(made, MAX_ATTEMPTS);
        let mut counting = Chain::new();
        for _ in 1..MAX_ATTEMPTS {
            assert!(counting.count_compaction());
        }
        assert!(!counting.count_compaction());
    }

    #[test]
    fn a_chain_is_spent_after_six_attempts() {
        let timing = RetryTiming::default();
        let mut chain = Chain::new();
        for attempt in 1..MAX_ATTEMPTS {
            assert_ne!(
                chain.after(route(), ErrorClass::Overloaded, None, timing),
                Next::Stop(Stopped::Spent),
                "attempt {attempt}"
            );
        }
        assert_eq!(
            chain.after(route(), ErrorClass::Overloaded, None, timing),
            Next::Stop(Stopped::Spent)
        );
    }

    // A retry routes to the failed route first, and a route given up is never a
    // step of its own chain again.
    #[test]
    fn the_next_attempt_retries_the_failed_route_before_falling_back() {
        let timing = RetryTiming::default();
        let mut chain = Chain::new();
        let failed = route();
        assert!(chain.fallback(FallbackStep::SameRoute).is_none());
        chain.after(failed, ErrorClass::Overloaded, None, timing);
        assert_eq!(
            chain.next_steps(false, false).front(),
            Some(&FallbackStep::SameRoute)
        );
        assert_eq!(
            chain
                .fallback(FallbackStep::SameModelDeployment)
                .map(|f| f.deployment_id),
            Some(failed.deployment_id)
        );
        chain.after(failed, ErrorClass::Authentication, None, timing);
        assert_eq!(
            chain.next_steps(true, true),
            VecDeque::from(steps(true, true)),
            "given up, it is not tried again"
        );
    }

    // The fifth step only where permitted, and only where a minimum gives it
    // something to fall below.
    #[test]
    fn the_degraded_step_needs_permission_and_a_minimum() {
        assert_eq!(steps(false, true).len(), 3);
        assert_eq!(steps(true, false).len(), 3);
        assert_eq!(steps(true, true).last(), Some(&FallbackStep::DegradedModel));
    }
}
