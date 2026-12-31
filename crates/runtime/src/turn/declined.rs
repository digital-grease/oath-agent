//! What a turn does where its model declines.
//!
//! A refusal is an answer, not a failure, and no other model is asked for a
//! different one: except the one its person named beforehand for exactly that,
//! a model's `after_refusal` in `models.toml`, asked once, and said so in every
//! client as it is. What a provider's policy blocked is never sent again to
//! any model, and nor is what no other model would answer differently
//! ([`NOT_FOR_ANOTHER`]).
//!
//! Where another is asked, it answers for the rest of the task: the
//! conversation still holds what the first declined, and asked again it would
//! decline again. A person who pins a model since has chosen, and that stands.
//!
//! Where none is, the turn ends refused, saying what was said of it and what
//! can be done. What was asked is left out of what later turns are shown
//! ([`crate::situation::without_declined`]).

use oath_core::event::{DomainEvent, EventEnvelope, InferenceRefused, NewEvent, StreamRef};
use oath_core::ids::{InvocationId, TaskId, TurnId};
use oath_core::session::{RoutePin, RoutePinKind};

use super::{SessionHandle, TurnProgress, TurnRunner};
use crate::action::Declined;
use crate::error::RuntimeResult;

/// What a provider declines that no other model is asked for: a request for
/// the model's own reasoning, word for word, which needs other words and not
/// another model, as Anthropic says of its category.
const NOT_FOR_ANOTHER: [&str; 1] = ["reasoning_extraction"];

/// A refusal of this turn's, kept for the words it ends with.
#[derive(Debug, Clone)]
pub(super) struct Refusal {
    /// The model that declined, by its configured name.
    model: String,
    /// What was said of it.
    declined: Declined,
    /// The model named to answer in its place, and why it could not be asked,
    /// where it could not.
    instead: Option<(String, String)>,
}

impl Refusal {
    /// Why the turn ended, and what its person can do, in their words.
    pub(super) fn detail(&self) -> String {
        let Declined {
            message,
            category,
            blocked,
        } = &self.declined;
        let model = oath_core::text::reveal(&self.model);
        let what = category
            .as_deref()
            .map(|category| format!(" ({})", oath_core::text::reveal(category)))
            .unwrap_or_default();
        let mut said = if *blocked {
            format!("`{model}`'s provider stopped this{what}: {message}")
        } else if message.trim().is_empty() {
            format!("`{model}` declined this{what}, and gave no reason")
        } else {
            format!("`{model}` declined this{what}: {message}")
        };
        if let Some((instead, why)) = &self.instead {
            said.push_str(&format!(
                ". `{}`, named to answer in its place, could not be asked: {why}",
                oath_core::text::reveal(instead)
            ));
        }
        said.push_str(match (blocked, category.as_deref()) {
            (true, _) => ". It is not sent again, and what you asked is left out of what a model sees from here",
            (false, Some("reasoning_extraction")) => {
                ". It declines to give its own reasoning word for word: ask for a short \
                 explanation, or for what it did, instead. What you asked is left out of what a \
                 model sees from here"
            }
            (false, Some("cyber")) => {
                ". What you asked is left out of what a model sees from here: say it another way, \
                 or pin another model and send it again. Its provider has a program that lifts \
                 this for verified security work"
            }
            (false, _) => {
                ". What you asked is left out of what a model sees from here: say it another way, \
                 or pin another model and send it again"
            }
        });
        said
    }
}

/// The model that answers for `task` in place of one that declined earlier in
/// it, as its events say: the last that was asked so, unless its person has
/// pinned the session, or taken a pin off, since.
pub(super) fn answers_instead(events: &[EventEnvelope], task: TaskId) -> Option<String> {
    events.iter().rev().find_map(|event| match &event.payload {
        // The person chose since: nothing before it holds.
        DomainEvent::SessionRoutePinned(_) | DomainEvent::SessionRouteUnpinned(_) => Some(None),
        DomainEvent::InferenceRefused(refused) if event.task_id == Some(task) => {
            refused.answered_by.clone().map(Some)
        }
        _ => None,
    })?
}

impl TurnRunner<'_> {
    /// Record that `model` declined in `invocation_id`, and say whether the
    /// turn goes on: with the model its person named to answer in its place,
    /// which every later call of the task is then routed to.
    pub(super) fn declined(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        invocation_id: InvocationId,
        model: String,
        declined: &Declined,
    ) -> RuntimeResult<bool> {
        let named = self.router.registry().after_refusal(&model).filter(|_| {
            // Once: a second refusal is the last word on it.
            progress.instead.is_none()
                && !declined.blocked
                && !declined
                    .category
                    .as_deref()
                    .is_some_and(|category| NOT_FOR_ANOTHER.contains(&category))
        });
        let answered_by = named.map(str::to_owned);
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::inference(invocation_id),
                    self.clock.now(),
                    DomainEvent::InferenceRefused(InferenceRefused {
                        invocation_id,
                        model: model.clone(),
                        blocked: declined.blocked,
                        category: declined.category.clone(),
                        message: declined
                            .message
                            .chars()
                            .take(InferenceRefused::MESSAGE_CHARS)
                            .collect(),
                        answered_by: answered_by.clone(),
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
        progress.refusal = Some(Refusal {
            model,
            declined: declined.clone(),
            instead: None,
        });
        // Another family's model reads none of the first's reasoning.
        if answered_by.is_some() {
            progress.reasoning.clear();
        }
        let goes_on = answered_by.is_some();
        progress.instead = answered_by;
        Ok(goes_on)
    }

    /// What a route that could not be found means where a model was to answer
    /// in another's place, `why` in the person's words: the refusal of this
    /// turn's stands, saying so, and `true`; or, where that refusal was an
    /// earlier turn's, any model may be asked again, and `false`.
    pub(super) fn could_not_answer_instead(progress: &mut TurnProgress, why: &str) -> bool {
        let Some(instead) = progress.instead.take() else {
            return false;
        };
        match progress.refusal.as_mut() {
            Some(refusal) => {
                refusal.instead = Some((instead, why.to_owned()));
                true
            }
            None => false,
        }
    }
}

/// Whether a session's pin stands beside the model asked in place of the one
/// that declined: a pin to a provider does, since it says who may be asked at
/// all; one to a model does not, since its person named the other for when
/// that very model declines.
pub(super) fn pin_stands(pin: Option<&RoutePin>, instead: Option<&str>) -> bool {
    instead.is_none() || pin.is_none_or(|pin| pin.kind != RoutePinKind::Model)
}
