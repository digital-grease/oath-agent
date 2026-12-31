//! What a person says to a turn as it works, given to its model: after the results of the answer it
//! was making, as their words, where it stays for the rest of the turn.

use oath_cognition::context::FragmentSource;
use oath_core::event::{
    ContentRef, DomainEvent, NewEvent, StreamRef, TurnMessageHeard, UserMessageReceived,
};
use oath_core::ids::{EventId, TurnId};
use oath_store::StateMutation;
use oath_store::repository::session as session_repo;

use super::{SessionHandle, StopReason, TurnProgress, TurnRunner};
use crate::budget::TurnBudget;
use crate::situation;

/// What the host says above a person's words that came as the turn worked.
const SINCE: &str = "The person said this while you worked, after all that is above. If it asks \
                     something, answer it in words beside your next call. Then go on with the \
                     work, unless it says otherwise.";

/// What a call is answered that was written to follow a command its person's words let go.
pub(super) const NOT_RUN_BESIDE: &str = "not run: the command asked for before it still runs. \
                                         Ask for it again once that has ended, or now if it may \
                                         run beside it.";

/// What a call is answered that its person's words came before, to be heard at once.
pub(super) const NOT_RUN_NOW: &str = "not run: the person stopped you to say what follows. Ask \
                                      for it again if it is still wanted.";

/// What is added to a call they ended.
pub(super) const STOPPED: &str = "\nThe person stopped it to say what follows.";

/// One thing a person said to the turn.
#[derive(Debug, Clone)]
pub(super) struct Said {
    event: EventId,
    message: UserMessageReceived,
    /// Which of the turn's answers it stands after: none for what came before the first.
    pub(super) after: Option<u32>,
}

impl TurnRunner<'_> {
    /// Whether the turn was said something its model has not been given. A store that cannot be
    /// read says nothing, and the turn's next step finds it out.
    pub(super) fn is_spoken_to(&self, turn_id: TurnId) -> bool {
        self.writer
            .database()
            .reader()
            .and_then(|reader| session_repo::unheard(&reader, turn_id))
            .is_ok_and(|unheard| unheard > 0)
    }

    /// Whether something was said to the turn that it is to hear at once and has not heard.
    pub(super) fn is_told_now(&self, handle: &SessionHandle, turn_id: TurnId) -> bool {
        if !self.is_spoken_to(turn_id) {
            return false;
        }
        let of = |event_type| oath_store::EventQuery {
            event_type: oath_core::event::EventType::new(event_type).ok(),
            ..oath_store::EventQuery::for_session(handle.session_id)
        };
        let (Ok(said), Ok(heard), Ok(unsaid)) = (
            self.events.read(&of("turn.message.received")),
            self.events.read(&of("turn.message.heard")),
            self.events.read(&of("turn.message.withdrawn")),
        ) else {
            return false;
        };
        let mut heard = crate::session::heard_in(&heard);
        heard.extend(crate::session::taken_back_unheard(&unsaid));
        said.iter().any(|event| {
            matches!(&event.payload, DomainEvent::TurnMessageReceived(said)
                if said.turn_id == turn_id && said.now)
                && !heard.contains(&event.id)
        })
    }

    /// Wait until its person says something it is to hear at once.
    pub(super) async fn told_now(&self, handle: &SessionHandle, turn_id: TurnId) {
        // Nobody speaks to a child's turn but its parent.
        if self.catalog.is_childs() {
            std::future::pending::<()>().await;
        }
        loop {
            tokio::time::sleep(crate::waits::ANSWER_POLL).await;
            if self.is_told_now(handle, turn_id) {
                return;
            }
        }
    }

    /// What the turn had heard before it waited, for a turn that goes on.
    pub(super) fn heard_before(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
    ) -> crate::error::RuntimeResult<()> {
        let all = self
            .events
            .read(&oath_store::EventQuery::for_session(handle.session_id))?;
        let said: std::collections::HashMap<EventId, &UserMessageReceived> =
            crate::session::said_to(&all, turn_id).collect();
        for event in all.iter().filter(|event| event.turn_id == Some(turn_id)) {
            match &event.payload {
                DomainEvent::TurnMessageHeard(heard) => {
                    progress.reply_due = true;
                    for id in &heard.messages {
                        progress.said.extend(said.get(id).map(|message| Said {
                            event: *id,
                            message: (*message).clone(),
                            after: heard.after,
                        }));
                    }
                }
                DomainEvent::AssistantMessageCompleted(message) if !message.cut_off => {
                    progress.reply_due = false;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Give the model what its person has said since it was last given anything.
    pub(super) fn hear(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
    ) -> Result<(), StopReason> {
        let after = progress.last_answer;
        let new = loop {
            if !self.is_spoken_to(turn_id) {
                return Ok(());
            }
            let all = self
                .events
                .read(&oath_store::EventQuery::for_session(handle.session_id))?;
            let heard = crate::session::heard_in(&all);
            let new: Vec<Said> = crate::session::said_to(&all, turn_id)
                .filter(|(id, _)| !heard.contains(id))
                .map(|(event, message)| Said {
                    event,
                    message: message.clone(),
                    after,
                })
                .collect();
            if new.is_empty() {
                return Ok(());
            }
            let given = self.commit(
                NewEvent::builder(
                    StreamRef::turn(turn_id),
                    self.clock.now(),
                    DomainEvent::TurnMessageHeard(TurnMessageHeard {
                        turn_id,
                        messages: new.iter().map(|said| said.event).collect(),
                        after,
                    }),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                vec![StateMutation::HearInTurn {
                    turn_id,
                    messages: new.iter().map(|said| said.event).collect(),
                }],
            );
            match given {
                Ok(given) => {
                    progress.last_event = given.id;
                    break new;
                }
                // One was taken back since they were read: they are read again.
                Err(crate::error::RuntimeError::Store(oath_store::StoreError::TakenBack(_))) => {}
                Err(error) => return Err(error.into()),
            }
        };
        // Its files are looked at as those of the message that began the turn are.
        let files: Vec<_> = new
            .iter()
            .flat_map(|said| said.message.files.iter().cloned())
            .filter(|file| !file.media_type.starts_with("text/"))
            .map(crate::given::ToLook::from)
            .collect();
        if !files.is_empty() {
            self.given(handle, progress);
            progress.given.get_or_insert_default().extend(files);
        }
        progress.said.extend(new);
        progress.reply_due = true;
        progress.consecutive_refused = 0;
        budget.is_moved();
        Ok(())
    }

    /// What was said to the turn, as its model is given it: the words, what came with them, and
    /// after the newest one line of the host's.
    pub(super) fn said_fragments(&self, progress: &TurnProgress) -> Vec<FragmentSource> {
        let read = |id| {
            self.artifacts
                .get(id)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
        };
        let mut fragments = Vec::new();
        let mut heard = None;
        for said in &progress.said {
            // Said once over all that was heard together.
            let note = (heard != Some(said.after))
                .then(|| situation::answer_note(format!("host.said_since/{}", said.event), SINCE));
            heard = Some(said.after);
            let message = &said.message;
            // Whole, however long: they are what the person asks.
            let words = match &message.content {
                ContentRef::Inline { text, .. } => text.clone(),
                ContentRef::Artifact {
                    artifact_id,
                    digest_text,
                    ..
                } => read(*artifact_id).unwrap_or_else(|| digest_text.clone()),
            };
            let words = crate::integration_prompts::instruction(
                &words,
                message.integration_prompt.as_ref(),
            );
            let mut one = situation::instruction_fragment(&words);
            one.source_ref = format!("turn:said/{}", said.event);
            let given = note
                .into_iter()
                .chain([one])
                .chain(crate::editor::fragments(
                    &message.attachments,
                    &|attachment| read(attachment.artifact_id),
                ))
                .chain(crate::given::fragments(&message.files, &|file| {
                    read(file.artifact_id)
                }))
                .chain(crate::integration_prompts::fragment(message, &read));
            fragments.extend(given.map(|fragment| match said.after {
                Some(response) => fragment.after(response),
                None => fragment,
            }));
        }
        fragments
    }
}
