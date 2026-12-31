//! A turn that waits for a provider's limit to pass.
//!
//! Where another route may take a call, a limited one gives way to it at once.
//! Where none may, failing the turn throws away what it did for want of a
//! minute, so it waits: as long as the provider said, or, where it named no
//! wait, for longer each time, as its health cools the deployment
//! ([`oath_inference::health::Health::returns`]). Every wait is recorded as it
//! begins, with what is waited for and until when, so a person watching sees a
//! turn that waits and not one that hangs, and one unattended has its time
//! accounted for.
//!
//! Only a limit that passes by itself is waited for: a rate, or a provider with
//! no room. A turn waits within its own running time, which a wait counts
//! against, and one whose time would run out first ends at once, saying so
//! rather than sleeping through what is left of it. Where its provider names no
//! wait it waits no longer than [`LONGEST_GUESSING`] in all, since an answer
//! that always says "later" may be a limit that never passes; a person's own
//! bound, `[turn] max_waiting_minutes`, stands for both.
//!
//! A limit its provider said is nearly spent is waited for before it refuses
//! anything: each call takes its place among those about to go to its
//! deployment ([`oath_inference::health::Health::pace`]), so several agents at
//! work together are spread over the limit instead of all meeting it.

use std::time::Duration;

use oath_core::event::{DomainEvent, InferenceWaiting, NewEvent, StreamRef};
use oath_core::ids::{DeploymentId, InvocationId, TurnId};
use oath_core::inference::RetryReason;
use oath_core::time::Timestamp;
use oath_inference::ErrorClass;
use oath_inference::allowance::Needs;
use oath_inference::health::Place;
use oath_inference::routing::{Returning, RouteRequest};

use super::{SessionHandle, TurnProgress, TurnRunner};
use crate::budget::TurnBudget;
use crate::error::RuntimeResult;

/// The most one stretch of waiting may come to where the provider names no
/// wait and its person set no bound. **Provisional**: a limit counted by the minute has passed several
/// times over.
const LONGEST_GUESSING: Duration = Duration::from_secs(15 * 60);

/// The least a wait is, so that a provider answering "no wait" to every call
/// is not asked without end.
const LEAST: Duration = Duration::from_secs(1);

/// The least a wait is to be told: a shorter one is over before it is read.
pub(super) const TOLD: Duration = Duration::from_secs(3);

/// How uneven a wait is made, as a divisor of it: a call waits up to a fifth
/// longer than it was asked to, so that several agents limited together do
/// not all come back at once and meet the limit again.
const UNEVEN: u32 = 5;

/// What a turn has waited since a model last answered it.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Waited {
    /// Altogether.
    all: Duration,
    /// Of it, on limits whose provider named no wait.
    guessing: Duration,
}

/// Why a turn does not wait for a route that would come back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TooLong {
    /// Its own running time ends first.
    PastItsTime,
    /// It has waited as long as it may.
    LongEnough(Duration),
}

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PastItsTime => f.write_str("the turn's own running time ends before then"),
            Self::LongEnough(waited) => {
                write!(f, "the turn has waited {} for it already", spelled(*waited))
            }
        }
    }
}

/// `length` in the largest unit that says it: `40 s`, `12 min`, `3 h 5 min`.
fn spelled(length: Duration) -> String {
    let seconds = length.as_secs();
    match (seconds / 3_600, seconds / 60 % 60) {
        (0, 0) => format!("{seconds} s"),
        (0, minutes) => format!("{minutes} min"),
        (hours, 0) => format!("{hours} h"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

/// `wait`, made uneven by `call`'s identity, which no two calls share: never
/// shorter than it was.
pub(super) fn uneven(wait: Duration, call: InvocationId) -> Duration {
    let spread = wait / UNEVEN;
    let bytes = blake3::hash(call.to_string().as_bytes());
    let part = u32::from(bytes.as_bytes()[0]);
    wait + spread * part / 255
}

impl TurnRunner<'_> {
    /// Whether a turn waits for a provider's limit at all.
    pub(super) fn waits(&self) -> bool {
        self.retry_timing.patience != Some(Duration::ZERO)
    }

    /// How long to wait for what `request` could be routed to once a limit
    /// passes, if anything could and the turn may wait so long: the wait, and
    /// what is waited for.
    pub(super) fn worth_waiting(
        &self,
        request: &RouteRequest<'_>,
        budget: &TurnBudget,
        waited: &Waited,
    ) -> Option<Result<(Duration, Returning), TooLong>> {
        if !self.waits() {
            return None;
        }
        let returning = self.router.returning(request, self.clock.now())?;
        Some(
            self.may_wait(&returning, budget, waited)
                .map(|wait| (wait, returning)),
        )
    }

    /// How long to wait for `returning`, where the turn may wait so long.
    pub(super) fn may_wait(
        &self,
        returning: &Returning,
        budget: &TurnBudget,
        waited: &Waited,
    ) -> Result<Duration, TooLong> {
        let now = self.clock.now();
        let wait = returning.at.saturating_duration_since(now).max(LEAST);
        let (most, so_far) = match self.retry_timing.patience {
            Some(patience) => (patience, waited.all),
            None if returning.said => (Duration::MAX, waited.all),
            None => (LONGEST_GUESSING, waited.guessing),
        };
        if budget.running_left(now).is_some_and(|left| left <= wait) {
            Err(TooLong::PastItsTime)
        } else if so_far.saturating_add(wait) > most {
            Err(TooLong::LongEnough(so_far))
        } else {
            Ok(wait)
        }
    }

    /// Wait `wait` for `returning`, recorded as it begins. Says whether the
    /// wait was seen through, rather than the turn cancelled in it.
    pub(super) async fn wait_for_limit(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        wait: Duration,
        returning: &Returning,
        waited: &mut Waited,
    ) -> RuntimeResult<bool> {
        let wait = uneven(wait, self.writer.ids().next());
        waited.all = waited.all.saturating_add(wait);
        if !returning.said {
            waited.guessing = waited.guessing.saturating_add(wait);
        }
        let until = self.clock.now().saturating_add(wait);
        self.record_waiting(handle, turn_id, progress, returning, until)?;
        let seen_through = tokio::select! {
            () = tokio::time::sleep(wait) => true,
            () = self.cancellation.cancelled() => false,
        };
        if seen_through {
            self.router
                .health()
                .waited_out(returning.deployment_id, returning.at);
        }
        Ok(seen_through)
    }

    /// This call's place among those about to go to `deployment_id`, once it
    /// has come: of `input_tokens`, those the turn's last call left in its
    /// provider's cache counted for nothing where the limit counts none. None
    /// where the turn was cancelled first. A turn whose time would run out
    /// first does not wait: its provider may yet take the call.
    pub(super) async fn pace(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &TurnBudget,
        deployment_id: DeploymentId,
        input_tokens: u64,
    ) -> RuntimeResult<Option<Place<'_>>> {
        let needs = Needs {
            input_tokens,
            cached_tokens: progress
                .cached
                .filter(|(on, _)| *on == deployment_id)
                .map_or(0, |(_, tokens)| tokens),
        };
        let now = self.clock.now();
        let place = self.router.health().pace(deployment_id, needs, now);
        let wait = place.wait;
        if wait.is_zero()
            || !self.waits()
            || budget.running_left(now).is_some_and(|left| left <= wait)
        {
            return Ok(Some(place));
        }
        if wait >= TOLD {
            let until = now.saturating_add(wait);
            let returning = Returning {
                deployment_id,
                class: ErrorClass::RateLimit,
                at: until,
                said: true,
            };
            self.record_waiting(handle, turn_id, progress, &returning, until)?;
        }
        Ok(tokio::select! {
            () = tokio::time::sleep(wait) => Some(place),
            () = self.cancellation.cancelled() => None,
        })
    }

    /// Record that the turn waits until `until` for `returning`.
    pub(super) fn record_waiting(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        returning: &Returning,
        until: Timestamp,
    ) -> RuntimeResult<()> {
        let deployment = self
            .router
            .registry()
            .get(returning.deployment_id)
            .map_or_else(
                || returning.deployment_id.to_string(),
                |entry| entry.deployment.name.clone(),
            );
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::turn(turn_id),
                    self.clock.now(),
                    DomainEvent::InferenceWaiting(InferenceWaiting {
                        deployment_id: returning.deployment_id,
                        deployment,
                        error_class: RetryReason::from(returning.class),
                        until,
                    }),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                Vec::new(),
            )?
            .id;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Several agents limited together come back apart, none before it was asked
    // to and none much after.
    #[test]
    fn a_wait_is_made_uneven_and_never_shorter() {
        let wait = Duration::from_secs(60);
        let waits: std::collections::BTreeSet<Duration> = (0..32)
            .map(|_| uneven(wait, InvocationId::generate()))
            .collect();
        assert!(waits.len() > 8, "{waits:?}");
        assert!(
            waits
                .iter()
                .all(|w| (wait..=wait + wait / UNEVEN).contains(w))
        );
        let call = InvocationId::generate();
        assert_eq!(uneven(wait, call), uneven(wait, call), "the same for one");
    }
}
