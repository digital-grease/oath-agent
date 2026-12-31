//! What a person says to a session's turn as it works.
//!
//! It starts no turn: `turn.message.received` names the turn it is said to, and is recorded only
//! while that turn runs or waits, which the commit judges, so a message and a turn's end that
//! meet are in one order, whichever process each came from. The turn gives it to its model after
//! what it is about ([`crate::turn`]). One that no turn was given before the last ended is what
//! the next turn answers. One its person takes back first (`turn.message.withdrawn`) is given to none
//! and answered by none, which the store holds a turn's start to.

use oath_core::event::{
    DomainEvent, EventEnvelope, StreamRef, TurnMessageReceived, TurnMessageWithdrawn,
    UserMessageReceived,
};
use oath_core::ids::{EventId, PrincipalId, SessionId, TurnId};
use oath_core::session::{LoopOutcome, SessionStatus, Turn, TurnStatus};
use oath_store::repository::{person_question, session as session_repo};
use oath_store::{EventQuery, EventStore as _, StateMutation, StoreError};

use super::SessionRuntime as _;
use super::{Admission, Declared, InProcessSessionRuntime, SessionIdentity};
use crate::error::{RuntimeError, RuntimeResult};
use crate::integration_prompts::PromptRequest;
use crate::turn::{Cancellation, TurnOutcome};

/// What became of what a person said to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// Its turn has it, and gives it to its model after what it is doing.
    ToTurn {
        /// Which turn.
        turn_id: TurnId,
        /// Where it is in the ledger.
        at: oath_core::event::GlobalSeq,
        /// Whether that turn waits, and is to be gone on with now.
        waits: bool,
    },
    /// It is the answer to what the turn had asked its person.
    Answered {
        /// Whether the turn waits for it, and is to be gone on with now.
        waits: bool,
    },
    /// No turn of the session is at work: it is a prompt, which starts one.
    NobodyWorks,
}

/// Which events of `all` were said to `turn`, in order, with what each holds: none that was taken
/// back before the turn's model was given it.
pub(crate) fn said_to(
    all: &[EventEnvelope],
    turn: TurnId,
) -> impl Iterator<Item = (EventId, &UserMessageReceived)> {
    let unsaid = taken_back_unheard(all);
    all.iter().filter_map(move |event| match &event.payload {
        DomainEvent::TurnMessageReceived(said)
            if said.turn_id == turn && !unsaid.contains(&event.id) =>
        {
            Some((event.id, &said.message))
        }
        _ => None,
    })
}

/// Which of what was said to any turn of `all` its person took back.
fn taken_back_in(all: &[EventEnvelope]) -> std::collections::HashSet<EventId> {
    all.iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::TurnMessageWithdrawn(withdrawn) => Some(withdrawn.message),
            _ => None,
        })
        .collect()
}

/// Which of these no model was given before, by a turn that heard it or that it began: they are no
/// part of the conversation.
pub(crate) fn taken_back_unheard(all: &[EventEnvelope]) -> std::collections::HashSet<EventId> {
    let mut unsaid = taken_back_in(all);
    if !unsaid.is_empty() {
        let heard = heard_in(all);
        let begun = begun_by(all);
        unsaid.retain(|message| !heard.contains(message) && !begun.contains(message));
    }
    unsaid
}

/// What began each turn of `all`.
fn begun_by(all: &[EventEnvelope]) -> std::collections::HashSet<EventId> {
    all.iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::TurnStarted(started) => Some(started.trigger_event_id),
            _ => None,
        })
        .collect()
}

/// `all` as whoever reads the conversation is shown it: nothing in it that its person took back
/// before any model was given it, nor that they did.
pub(crate) fn as_it_stands(all: Vec<EventEnvelope>) -> Vec<EventEnvelope> {
    let unsaid = taken_back_unheard(&all);
    if unsaid.is_empty() {
        return all;
    }
    all.into_iter()
        .filter(|event| match &event.payload {
            DomainEvent::TurnMessageWithdrawn(withdrawn) => !unsaid.contains(&withdrawn.message),
            _ => !unsaid.contains(&event.id),
        })
        .collect()
}

/// Which of what was said to any turn of `all` was given to its model.
pub(crate) fn heard_in(all: &[EventEnvelope]) -> std::collections::HashSet<EventId> {
    all.iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::TurnMessageHeard(heard) => Some(&heard.messages),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

impl InProcessSessionRuntime {
    /// Take back what was said to a turn of the session's, recorded at `at`, as `by`, its person:
    /// the turn that is to be stopped for it, one begun to answer it whose model was given nothing
    /// else they said.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for another person's session, and where nothing was said
    /// there.
    pub(super) fn taken_back(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        at: oath_core::event::GlobalSeq,
    ) -> RuntimeResult<Option<TurnId>> {
        let identity = self.identity(session_id)?;
        if identity.principal_id != by {
            return Err(RuntimeError::Refused(
                "only the session's own person takes back what was said to its turn".to_owned(),
            ));
        }
        let all = self.events.read(&EventQuery::for_session(session_id))?;
        let said = all.iter().find_map(|event| match &event.payload {
            DomainEvent::TurnMessageReceived(said) if event.global_seq == at => {
                Some((event.id, said.turn_id))
            }
            _ => None,
        });
        let Some((message, turn_id)) = said else {
            return Err(RuntimeError::Refused(
                "nothing was said to a turn there".to_owned(),
            ));
        };
        if taken_back_in(&all).contains(&message) {
            return Ok(None);
        }
        let event = oath_core::event::NewEvent::builder(
            StreamRef::session(session_id),
            self.clock.now(),
            DomainEvent::TurnMessageWithdrawn(TurnMessageWithdrawn { turn_id, message }),
        )
        .principal(by)
        .session(session_id)
        .turn(turn_id)
        .agent(identity.agent_id)
        .caused_by(message)
        .build();
        let take_back = StateMutation::TakeBackFromTurn { turn_id, message };
        self.writer.commit(event, vec![take_back])?;
        // From here on none is begun for it; one that was is at it, and may have been given what
        // else was said to it meanwhile too.
        let Some(turn) = self
            .turn_at_work(&identity)?
            .filter(|turn| turn.trigger_event_id == message)
        else {
            return Ok(None);
        };
        let given_more = !self
            .events
            .read(&EventQuery::for_stream(StreamRef::turn(turn.id)))?
            .iter()
            .all(|event| !matches!(event.payload, DomainEvent::TurnMessageHeard(_)));
        Ok((!given_more).then_some(turn.id))
    }

    /// Have what the person asked to be remembered in what they said to turns be proposed, once a
    /// model has it: until then they may take it back. Each is read once.
    pub(super) fn remember_what_was_said(&self, session_id: SessionId) -> RuntimeResult<()> {
        let said_any = self.events.read(&EventQuery {
            event_type: oath_core::event::EventType::new("turn.message.received").ok(),
            limit: Some(1),
            ..EventQuery::for_session(session_id)
        })?;
        if said_any.is_empty() {
            return Ok(());
        }
        let identity = self.identity(session_id)?;
        let all = self.events.read(&EventQuery::for_session(session_id))?;
        let (taken_back, heard, begun) = (taken_back_in(&all), heard_in(&all), begun_by(&all));
        let read: std::collections::HashSet<EventId> = (all.iter())
            .filter(|event| matches!(event.payload, DomainEvent::MemoryProposalCreated(_)))
            .filter_map(|event| event.causation_id)
            .collect();
        // One no turn heard is in the conversation that the next prompt's turn read.
        let prompted = (all.iter())
            .filter(|event| begun.contains(&event.id))
            .filter(|event| matches!(event.payload, DomainEvent::UserMessageReceived(_)))
            .map(|event| event.global_seq)
            .max();
        for event in &all {
            let DomainEvent::TurnMessageReceived(said) = &event.payload else {
                continue;
            };
            let has_been_given = heard.contains(&event.id)
                || begun.contains(&event.id)
                || prompted.is_some_and(|at| at > event.global_seq);
            if !has_been_given || taken_back.contains(&event.id) || read.contains(&event.id) {
                continue;
            }
            self.memory.remember_in_message(
                &crate::memory::Origin {
                    principal_id: identity.principal_id,
                    project: Some(identity.workspace_id),
                    session_id: Some(session_id),
                    task_id: event.task_id,
                    agent_id: Some(identity.agent_id),
                },
                &self.content_text(&said.message.content)?,
                event.id,
            )?;
        }
        Ok(())
    }

    /// The turn of the session's own agent that runs or waits, where one does.
    pub(super) fn turn_at_work(&self, identity: &SessionIdentity) -> RuntimeResult<Option<Turn>> {
        Ok(
            session_repo::list_turns(&self.db.reader()?, identity.session_id)?
                .into_iter()
                .rfind(|turn| turn.agent_id.is_none_or(|agent| agent == identity.agent_id))
                .filter(|turn| matches!(turn.status, TurnStatus::Running | TurnStatus::Waiting)),
        )
    }

    /// Wait until the session's own turn, where it waits, has something said to it that it has
    /// not heard and can hear, which it cannot while it waits for an answer too, looking as often as a call inside an execution looks for an answer. A store
    /// that cannot be read says nothing here: what waits beside this finds it out.
    pub(super) async fn a_waiting_turn_is_spoken_to(&self, identity: &SessionIdentity) {
        loop {
            tokio::time::sleep(crate::waits::ANSWER_POLL).await;
            let spoken = self.turn_at_work(identity).is_ok_and(|turn| {
                turn.filter(|turn| turn.status == TurnStatus::Waiting)
                    .is_some_and(|turn| {
                        self.db
                            .reader()
                            .and_then(|reader| session_repo::unheard(&reader, turn.id))
                            .is_ok_and(|unheard| unheard > 0)
                            && self.wait_over(identity, &turn).unwrap_or(false)
                    })
            });
            if spoken {
                return;
            }
        }
    }

    /// Say `words` to the session's turn as `by`, its person, with what their editor attached and
    /// the MCP prompt they invoked. Where it is to hear them `now`, the answer it is writing ends
    /// where it is, and so does what it is running.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for another person's session, a paused or archived one,
    /// and as a prompt's attachments and invocation are refused.
    pub(super) async fn said(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        words: &str,
        attachments: Vec<crate::editor::Attachment>,
        invoked: Option<PromptRequest>,
        now: bool,
    ) -> RuntimeResult<Said> {
        let identity = self.identity(session_id)?;
        if identity.principal_id != by {
            return Err(RuntimeError::Refused(
                "only the session's own person speaks to its turn".to_owned(),
            ));
        }
        let Some(turn) = self.turn_at_work(&identity)? else {
            return Ok(Said::NobodyWorks);
        };
        // What it asked its person is answered by what they say next, whether it waits for that
        // yet or not.
        let asked = person_question::list_pending_for_session(&self.db.reader()?, session_id)?;
        if let Some(question) = asked.into_iter().next() {
            if invoked.is_some() {
                return Err(RuntimeError::Refused(format!(
                    "the session's turn asked its person question {}, and an MCP prompt is no \
                     answer; answer it, then invoke the prompt",
                    question.id
                )));
            }
            self.answer_question_giving(by, question.id, words, attachments)?;
            let paused = self.session_status(session_id)? == SessionStatus::Paused;
            let waits = self
                .turn_at_work(&identity)?
                .is_some_and(|now| now.id == turn.id && now.status == TurnStatus::Waiting);
            return Ok(Said::Answered {
                waits: waits && !paused,
            });
        }
        self.refuse_unless_scheduled(session_id, "hears nothing until it is resumed")?;
        let task_id = turn
            .task_id
            .ok_or(RuntimeError::NoCurrentTask(session_id))?;
        let message_id = self.writer.ids().next();
        let received = self
            .received(&identity, task_id, words, attachments, invoked, message_id)
            .await?;
        let event = oath_core::event::NewEvent::builder(
            StreamRef::session(session_id),
            self.clock.now(),
            DomainEvent::TurnMessageReceived(TurnMessageReceived {
                turn_id: turn.id,
                message: received.message.clone(),
                now,
            }),
        )
        .id(message_id)
        .principal(by)
        .session(session_id)
        .turn(turn.id)
        .task(task_id)
        .agent(identity.agent_id)
        .build();
        let mut batch = vec![(event, vec![StateMutation::SayToTurn { turn_id: turn.id }])];
        batch.extend(received.taints.iter().cloned());
        let at = match self.writer.commit_all(batch) {
            Ok(recorded) => recorded[0].global_seq,
            // It ended meanwhile.
            Err(StoreError::InvalidTransition { .. }) => return Ok(Said::NobodyWorks),
            Err(error) => return Err(error.into()),
        };
        self.taken(&identity, task_id, &received);
        // It may have begun to wait since.
        let waits = self
            .turn_at_work(&identity)?
            .is_some_and(|now| now.id == turn.id && now.status == TurnStatus::Waiting);
        // Heard by what runs the turn's children while it waits for them.
        self.messages_sent.send_modify(|told| *told += 1);
        Ok(Said::ToTurn {
            turn_id: turn.id,
            at,
            waits,
        })
    }

    /// What the interrupted turns whose ends are `run` were asked: the message the first of them
    /// answers, and then what its person said to any of them, in order; nothing where no message
    /// started one.
    pub(super) fn asked_of(
        &self,
        all: &[EventEnvelope],
        run: &[&EventEnvelope],
    ) -> RuntimeResult<Option<String>> {
        let turns: std::collections::HashSet<TurnId> = run
            .iter()
            .filter_map(|event| match &event.payload {
                DomainEvent::TurnCompleted(ended) => Some(ended.turn_id),
                _ => None,
            })
            .collect();
        let unsaid = taken_back_unheard(all);
        let said_in = |event: &&EventEnvelope| {
            matches!(&event.payload, DomainEvent::TurnMessageReceived(said)
                if turns.contains(&said.turn_id) && !unsaid.contains(&event.id))
        };
        // What started the first of them; or, of one that another act did, the latest message
        // that was not said to any.
        let began = run.first().and_then(|event| match &event.payload {
            DomainEvent::TurnCompleted(ended) => Some(ended.turn_id),
            _ => None,
        });
        let trigger = match began {
            Some(turn) => {
                session_repo::get_turn(&self.db.reader()?, turn)?.map(|turn| turn.trigger_event_id)
            }
            None => None,
        };
        let first = all
            .iter()
            .find(|event| Some(event.id) == trigger)
            .and_then(|event| event.payload.said_by_the_person())
            .or_else(|| {
                all.iter()
                    .rev()
                    .filter(|event| !said_in(event))
                    .find_map(|event| event.payload.said_by_the_person())
            });
        let Some(first) = first else {
            return Ok(None);
        };
        let mut asked = self.content_text(&first.content)?;
        for since in all.iter().filter(said_in) {
            if let Some(message) = since.payload.said_by_the_person() {
                asked.push_str("\n\nAnd while you worked on that, they said:\n\n");
                asked.push_str(&self.content_text(&message.content)?);
            }
        }
        Ok(Some(asked))
    }

    /// What the session's person said to turns of its that are over and that none has answered, in
    /// the order it was said, each by its event with the words a turn is asked: what a turn's
    /// model was not given, and what it was given and said nothing after before a limit or a
    /// failure ended it. Read from the ledger, so that it is the same whoever asks and when.
    ///
    /// None of a turn its person stopped, but for one stopped for words that were taken back, whose
    /// words stand in the conversation for their next prompt, nor of one its host's stop interrupted, which goes on with them; and none said
    /// before a prompt that has started a turn since, which read them there.
    fn left_unanswered(&self, session_id: SessionId) -> RuntimeResult<Vec<(EventId, String)>> {
        let said_any = self.events.read(&EventQuery {
            event_type: oath_core::event::EventType::new("turn.message.received").ok(),
            ..EventQuery::for_session(session_id)
        })?;
        if said_any.is_empty() {
            return Ok(Vec::new());
        }
        let turns = session_repo::list_turns(&self.db.reader()?, session_id)?;
        let begun: std::collections::HashSet<EventId> =
            turns.iter().map(|turn| turn.trigger_event_id).collect();
        let all = self.events.read(&EventQuery::for_session(session_id))?;
        let taken_back = taken_back_in(&all);
        // One stopped for what it was begun to answer, which was taken back, takes nothing else
        // with it: it merely ended.
        let stopped_alone = |turn: TurnId| {
            (turns.iter()).any(|one| one.id == turn && taken_back.contains(&one.trigger_event_id))
        };
        let ended = |turn: TurnId| {
            let outcome = all.iter().rev().find_map(|event| match &event.payload {
                DomainEvent::TurnCompleted(ended) if ended.turn_id == turn => Some(ended.outcome),
                _ => None,
            });
            if outcome == Some(LoopOutcome::Cancelled) && stopped_alone(turn) {
                return Some(LoopOutcome::Failed);
            }
            outcome
        };
        let heard_at = |id: EventId| {
            all.iter().find_map(|event| match &event.payload {
                DomainEvent::TurnMessageHeard(given) if given.messages.contains(&id) => {
                    Some(event.global_seq)
                }
                _ => None,
            })
        };
        let spoke_after = |turn: TurnId, at: oath_core::event::GlobalSeq| {
            all.iter().any(|event| {
                event.turn_id == Some(turn)
                    && event.global_seq > at
                    && matches!(event.payload, DomainEvent::AssistantMessageCompleted(_))
            })
        };
        let prompted_after = |at: oath_core::event::GlobalSeq| {
            all.iter().any(|event| {
                event.global_seq > at
                    && matches!(event.payload, DomainEvent::UserMessageReceived(_))
                    && begun.contains(&event.id)
            })
        };
        said_any
            .iter()
            .filter_map(|event| match &event.payload {
                DomainEvent::TurnMessageReceived(said) => Some((event, said)),
                _ => None,
            })
            .filter(|(event, said)| {
                let unanswered = match (ended(said.turn_id), heard_at(event.id)) {
                    (
                        None
                        | Some(
                            LoopOutcome::Waiting
                            | LoopOutcome::Cancelled
                            | LoopOutcome::Interrupted,
                        ),
                        _,
                    ) => false,
                    (Some(_), None) => true,
                    (
                        Some(
                            LoopOutcome::BudgetExhausted
                            | LoopOutcome::Failed
                            | LoopOutcome::PolicyBlocked,
                        ),
                        Some(at),
                    ) => !spoke_after(said.turn_id, at),
                    (Some(_), Some(_)) => false,
                };
                unanswered
                    && !taken_back.contains(&event.id)
                    && !begun.contains(&event.id)
                    && !prompted_after(event.global_seq)
            })
            .map(|(event, said)| {
                Ok((
                    event.id,
                    crate::integration_prompts::instruction(
                        &self.content_text(&said.message.content)?,
                        said.message.integration_prompt.as_ref(),
                    ),
                ))
            })
            .collect()
    }

    /// `outcome`, a turn's of the session's own agent, or that of the last turn its person's
    /// words then started ([`Self::answer_left`]).
    pub(super) async fn answer_what_was_left(
        &self,
        session_id: SessionId,
        outcome: TurnOutcome,
        cancellation: &Cancellation,
        by_person: Option<Declared>,
    ) -> RuntimeResult<TurnOutcome> {
        // What waits is gone on with, and its person stopped what was cancelled.
        if matches!(
            outcome.outcome,
            LoopOutcome::Waiting | LoopOutcome::Cancelled | LoopOutcome::Interrupted
        ) {
            return Ok(outcome);
        }
        let then = self
            .answer_left(session_id, cancellation, by_person)
            .await?;
        Ok(then.unwrap_or(outcome))
    }

    /// Answer what was said to turns that ended without answering it: each thing in a turn of
    /// its own, in the order they were said, as each prompt is, admitted as `by_person` declares
    /// or else as the turn it was said to was. What the last of them came to; nothing where
    /// nothing was left.
    pub(super) async fn answer_left(
        &self,
        session_id: SessionId,
        cancellation: &Cancellation,
        by_person: Option<Declared>,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        let mut last = None;
        loop {
            if self.session_status(session_id)? != SessionStatus::Active
                || cancellation.is_cancelled()
            {
                return Ok(last);
            }
            let identity = self.identity(session_id)?;
            if self.turn_at_work(&identity)?.is_some() {
                return Ok(last);
            }
            let Some((trigger, words)) = self.left_unanswered(session_id)?.into_iter().next()
            else {
                return Ok(last);
            };
            let intent = by_person.unwrap_or_else(|| {
                let before = self
                    .db
                    .reader()
                    .and_then(|reader| session_repo::list_turns(&reader, session_id))
                    .ok()
                    .and_then(|turns| {
                        turns
                            .into_iter()
                            .rfind(|turn| turn.agent_id.is_none_or(|a| a == identity.agent_id))
                    })
                    .and_then(|turn| turn.intent);
                Declared::said(before.unwrap_or(self.config.intent))
            });
            let snapshot = self.snapshot(session_id).await?;
            let task = snapshot
                .task
                .ok_or(RuntimeError::NoCurrentTask(session_id))?;
            let state = snapshot.state.ok_or(RuntimeError::TaskNotFound(task.id))?;
            let checkpoint = self.checkpoint_before_turn(session_id);
            let outcome = Box::pin(self.run_root_turn(
                &identity,
                task,
                state,
                &words,
                trigger,
                checkpoint,
                cancellation.clone(),
                Admission::fresh(intent, self.config.limits_for(intent.intent)),
            ))
            .await;
            let outcome = match outcome {
                // Taken back as it was about to be answered.
                Err(RuntimeError::Store(StoreError::TakenBack(_))) => continue,
                outcome => outcome?,
            };
            let goes_on = !matches!(
                outcome.outcome,
                LoopOutcome::Waiting | LoopOutcome::Cancelled | LoopOutcome::Interrupted
            );
            last = Some(outcome);
            if !goes_on {
                return Ok(last);
            }
        }
    }
}
