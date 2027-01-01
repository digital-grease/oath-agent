//! A turn waiting on a background process's end or on its person's answer
//! (`PROCESS` and `USER_INPUT`).
//!
//! Both waits are durable: `turn.waiting` names what the turn waits for,
//! and the store says whether it has come, so a host that restarted finds
//! the same answer a running one would. A process's end is told by the
//! execution layer once its `process.ended` has committed
//! ([`InProcessSessionRuntime::process_endings`]), and a daemon resumes the
//! session's waiting turn as it does after an answered approval; a host that
//! was down when the process ended finds it at start, its recovery having
//! recorded the process `LOST`. A person's answer is recorded here, from
//! `question.answer`, `oath session answer`, or their next prompt to the
//! session, and resumes the turn the same way.
//!
//! An answer grants nothing: it is recorded as the person's
//! words, and the turn's model reads it as the call's result.

use oath_core::event::{DomainEvent, NewEvent, PersonQuestionAnswered, StreamRef, TurnWaiting};
use oath_core::ids::{PersonQuestionId, PrincipalId, SessionId};
use oath_core::session::{PersonQuestion, PersonQuestionStatus, Turn};
use oath_store::StateMutation;
use oath_store::repository::{
    person_question as question_repo, process as process_repo, session as session_repo,
};

use super::{AnsweredQuestion, InProcessSessionRuntime};
use crate::error::{RuntimeError, RuntimeResult};

impl InProcessSessionRuntime {
    /// Hear of each background process's end from now on, once it is
    /// recorded: what lets a host resume a turn waiting on one.
    #[must_use]
    pub fn process_endings(
        &self,
    ) -> tokio::sync::broadcast::Receiver<oath_execution::background::ProcessEnding> {
        self.supervisor.endings()
    }

    /// The last `turn.waiting` `turn` wrote: what it waits for now.
    pub(super) fn last_wait(&self, turn: &Turn) -> RuntimeResult<Option<TurnWaiting>> {
        // Written after the turn began, so read from the latest checkpoint
        // before it.
        Ok(self
            .events_for_turn(turn)?
            .into_iter()
            .rev()
            .find_map(|event| match event.payload {
                DomainEvent::TurnWaiting(waiting) if waiting.turn_id == turn.id => Some(waiting),
                _ => None,
            }))
    }

    /// The question the session's waiting root turn asked its person, while
    /// it is still pending, with the turn.
    pub(super) fn pending_question(
        &self,
        session_id: SessionId,
    ) -> RuntimeResult<Option<(Turn, PersonQuestion)>> {
        let Some(turn) = self.waiting_turn(session_id)? else {
            return Ok(None);
        };
        let Some(question_id) = self.last_wait(&turn)?.and_then(|wait| wait.question_id) else {
            return Ok(None);
        };
        Ok(question_repo::get(&self.db.reader()?, question_id)?
            .filter(|question| question.status == PersonQuestionStatus::Pending)
            .map(|question| (turn, question)))
    }

    /// Whether a waiting turn's last wait is on something that has not come:
    /// a question its person has not answered, processes none of which has
    /// ended, or a sign-in its person has neither given nor declined. A host's
    /// own resumes pass such a turn by.
    pub(super) fn waits_for_what_has_not_come(&self, turn: &Turn) -> RuntimeResult<bool> {
        let Some(wait) = self.last_wait(turn)? else {
            return Ok(false);
        };
        // A sign-in its person has not given nor declined.
        if wait.integration_id.is_some()
            && self
                .sign_in_wait(turn, &self.events_for_turn(turn)?)?
                .is_some_and(|wait| !wait.over)
        {
            return Ok(true);
        }
        let reader = self.db.reader()?;
        if let Some(question_id) = wait.question_id
            && question_repo::get(&reader, question_id)?
                .is_some_and(|question| question.status == PersonQuestionStatus::Pending)
        {
            return Ok(true);
        }
        if wait.process_ids.is_empty() {
            return Ok(false);
        }
        for process_id in &wait.process_ids {
            if process_repo::get(&reader, *process_id)?
                .is_none_or(|process| process.status.is_terminal())
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Record `by`'s answer to `question_id`, with `session.question.answered`:
    /// only the session's own principal answers it, only while it is pending,
    /// and an answer is bounded. Recording is the whole act: the caller resumes
    /// the turn, which a paused session's does not do until its person resumes
    /// it.
    ///
    /// The answer grants nothing.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::NotFound`] for an unknown question, and
    /// [`RuntimeError::Refused`] for another principal's, one no longer
    /// pending, or an answer that is empty or too long.
    pub fn answer_question(
        &self,
        by: PrincipalId,
        question_id: PersonQuestionId,
        answer: &str,
    ) -> RuntimeResult<AnsweredQuestion> {
        self.answer_question_giving(by, question_id, answer, Vec::new())
    }

    /// [`Self::answer_question`], with the files they gave with it.
    ///
    /// # Errors
    ///
    /// As [`Self::answer_question`], and for a file that may not be attached.
    pub fn answer_question_giving(
        &self,
        by: PrincipalId,
        question_id: PersonQuestionId,
        answer: &str,
        attachments: Vec<crate::editor::Attachment>,
    ) -> RuntimeResult<AnsweredQuestion> {
        self.settle_question(by, question_id, Some(answer), attachments)
    }

    /// Record that `by` would rather not answer `question_id`, which its turn goes on with as it does
    /// with an answer.
    ///
    /// # Errors
    ///
    /// As [`Self::answer_question`].
    pub fn decline_question(
        &self,
        by: PrincipalId,
        question_id: PersonQuestionId,
    ) -> RuntimeResult<AnsweredQuestion> {
        self.settle_question(by, question_id, None, Vec::new())
    }

    /// `answer` where they gave one, and that they declined where there is none.
    fn settle_question(
        &self,
        by: PrincipalId,
        question_id: PersonQuestionId,
        answer: Option<&str>,
        attachments: Vec<crate::editor::Attachment>,
    ) -> RuntimeResult<AnsweredQuestion> {
        let declined = answer.is_none();
        let answer = answer.unwrap_or(crate::questions::DECLINED);
        let reader = self.db.reader()?;
        let question = question_repo::get(&reader, question_id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("question {question_id}")))?;
        let session = session_repo::get(&reader, question.session_id)?
            .ok_or(RuntimeError::SessionNotFound(question.session_id))?;
        drop(reader);
        // The session's person answers, as the person who answers its
        // approvals does: another principal's words are not theirs.
        if session.principal_id != by {
            return Err(RuntimeError::Refused(
                "the question is another principal's to answer".to_owned(),
            ));
        }
        if question.status != PersonQuestionStatus::Pending {
            return Err(RuntimeError::Refused(format!(
                "question {question_id} is {}; only a pending question is answered",
                match question.status {
                    PersonQuestionStatus::Answered => "answered already",
                    _ => "withdrawn",
                }
            )));
        }
        let answer = crate::questions::checked_answer(answer).map_err(RuntimeError::Refused)?;
        let (edited, mut files) = self.attach(
            &self.identity(question.session_id)?,
            question.task_id,
            attachments,
        )?;
        self.given.taken(question.session_id, &files);
        // A file of the folder, given by an editor, is one given like any other.
        files.extend(edited.into_iter().map(|attached| {
            let path = crate::editor::file_path(&attached.uri).ok();
            let name = path.as_deref().and_then(std::path::Path::file_name);
            oath_core::event::GivenFile {
                artifact_id: attached.artifact_id,
                name: name.map_or_else(
                    || attached.uri.clone(),
                    |name| name.to_string_lossy().into_owned(),
                ),
                media_type: attached.media_type,
                path: path.map(|path| path.to_string_lossy().into_owned()),
                was_locked: false,
            }
        }));
        // Attributed to the turn that waits on it, when one does.
        let waiting = self
            .waiting_turn(question.session_id)?
            .filter(|turn| {
                self.last_wait(turn)
                    .ok()
                    .flatten()
                    .is_some_and(|wait| wait.question_id == Some(question_id))
            })
            .map(|turn| turn.id);
        let mut event = NewEvent::builder(
            StreamRef::session(question.session_id),
            self.clock.now(),
            DomainEvent::PersonQuestionAnswered(PersonQuestionAnswered {
                question_id,
                answer: answer.clone(),
                answered_by: by,
                files,
                declined,
            }),
        )
        .principal(by)
        .session(question.session_id)
        .task(question.task_id)
        .agent(question.agent_id);
        if let Some(turn_id) = waiting {
            event = event.turn(turn_id);
        }
        let answered = match self.writer.commit(
            event.build(),
            vec![StateMutation::AnswerPersonQuestion {
                question_id,
                answer,
                answered_by: by,
            }],
        ) {
            Ok(answered) => answered,
            // Answered or withdrawn between the read and the commit.
            Err(oath_store::StoreError::InvalidTransition { .. }) => {
                return Err(RuntimeError::Refused(format!(
                    "question {question_id} is no longer pending"
                )));
            }
            Err(error) => return Err(error.into()),
        };
        Ok(AnsweredQuestion {
            session_id: question.session_id,
            question_id,
            event_id: answered.id,
        })
    }
}
