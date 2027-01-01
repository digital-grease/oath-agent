//! Pausing, resuming, archiving and unarchiving a session.
//!
//! Each is the person's act, recorded with their principal, and each is a
//! status change committed with its event. A pause stops model spending
//! only: the turn loop reads the status where it would start a model call
//! and waits there (`turn.waiting` naming the pause), and the host's own
//! resumes leave a paused session alone, so it stays paused across a
//! restart until its person resumes it. An archive ends what the session
//! holds as a close does, through the one sequence both use, and an
//! unarchive restores the status the archive kept and restarts nothing.
//! A pause with nothing of the session running, and an archive, are
//! quiescent points, each checkpointed (`checkpoints`).

use oath_core::event::{
    DomainEvent, NewEvent, PersonQuestionWithdrawn, SessionArchived, SessionPaused, SessionResumed,
    SessionUnarchived, StreamRef,
};
use oath_core::ids::{EventId, PrincipalId, SessionId};
use oath_core::session::{Session, SessionStatus, TurnStatus};
use oath_store::StateMutation;
use oath_store::repository::{person_question as question_repo, session as session_repo};

use super::{Archived, InProcessSessionRuntime};
use crate::error::{RuntimeError, RuntimeResult};
use crate::turn::Cancellation;

impl InProcessSessionRuntime {
    /// A session's status now.
    pub(super) fn session_status(&self, session_id: SessionId) -> RuntimeResult<SessionStatus> {
        session_repo::get(&self.db.reader()?, session_id)?
            .map(|session| session.status)
            .ok_or(RuntimeError::SessionNotFound(session_id))
    }

    /// Refuse what a paused or archived session does not do, saying how to
    /// go on: `what` completes "the session is paused and ...".
    pub(super) fn refuse_unless_scheduled(
        &self,
        session_id: SessionId,
        what: &str,
    ) -> RuntimeResult<()> {
        match self.session_status(session_id)? {
            SessionStatus::Paused => Err(RuntimeError::Refused(format!(
                "the session is paused and {what}; resume it first"
            ))),
            // An archived session a restore continued elsewhere names the
            // session the conversation continues.
            SessionStatus::Archived => Err(RuntimeError::Refused(
                match oath_store::repository::restore::continued_in(&self.db.reader()?, session_id)?
                {
                    Some(oath_store::repository::restore::Continuation::In(continues)) => format!(
                        "the session is archived and {what}: a restore continued its \
                         conversation in session {continues}; prompt that session, or unarchive \
                         this one"
                    ),
                    _ => format!("the session is archived and {what}; unarchive it first"),
                },
            )),
            _ => Ok(()),
        }
    }

    /// The session, if it is `by`'s to `act` on.
    pub(super) fn persons_session(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        act: &str,
    ) -> RuntimeResult<Session> {
        let session = session_repo::get(&self.db.reader()?, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.principal_id != by {
            return Err(RuntimeError::Refused(format!(
                "the session is another principal's to {act}"
            )));
        }
        Ok(session)
    }

    /// Pause a session as `by`: `ACTIVE` to `PAUSED`, with `session.paused`.
    /// Nothing in flight is interrupted: a turn running finishes its model call
    /// or tool call and waits at the next model call it would start, and a
    /// continuation running children is told, and stops scheduling them. With
    /// no turn running, the pause is a quiescent point and is checkpointed.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s or not active.
    pub fn pause_session(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<()> {
        let session = self.persons_session(by, session_id, "pause")?;
        if session.status != SessionStatus::Active {
            return Err(RuntimeError::Refused(format!(
                "the session is {}; only an active session is paused",
                status_word(session.status)
            )));
        }
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::SessionPaused(SessionPaused {
                    session_id,
                    paused_by: by,
                }),
            )
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::PauseSession { session_id }],
        )?;
        self.pauses.send_modify(|n| *n = n.wrapping_add(1));
        // An agent program spends a plan as a model call spends money: each at
        // work is stopped where it is, and goes on when the session does.
        self.pause_programs(session_id);
        // A quiescent point when nothing of the session runs; a turn still
        // running is checkpointed when it stops at the pause.
        self.checkpoint_quiescent(session_id);
        Ok(())
    }

    /// Resume a paused session as `by`: `PAUSED` to `ACTIVE`, with
    /// `session.resumed`. Returns whether it was paused; one that was not is
    /// left as it is, since `session.resume` on it means what it meant before.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for a paused one that is not `by`'s.
    pub fn resume_paused(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<bool> {
        let status = self.session_status(session_id)?;
        if status != SessionStatus::Paused {
            return Ok(false);
        }
        self.persons_session(by, session_id, "resume")?;
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::SessionResumed(SessionResumed {
                    session_id,
                    resumed_by: by,
                }),
            )
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::ResumeSession { session_id }],
        )?;
        Ok(true)
    }

    /// Archive a session as `by`: refused while a turn of it runs or waits, as
    /// a close is. `session.archived` names the status it was archived from,
    /// and then what it holds ends as a close ends it: its children, remote
    /// tasks, servers, kernel (saved first), processes, leases and grants, and
    /// the questions it put to its person. Its work is consolidated unless it
    /// was closed, which consolidated it already. Its root agent is not ended,
    /// since an unarchive may restore it to work. Then it is checkpointed, a
    /// quiescent point.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s, has not
    /// started, is archived already, or has a turn running or waiting.
    pub async fn archive_session(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        cancellation: &Cancellation,
    ) -> RuntimeResult<Archived> {
        let session = self.persons_session(by, session_id, "archive")?;
        if !session.status.may_be_archived() {
            return Err(RuntimeError::Refused(match session.status {
                SessionStatus::Archived => "the session is archived already".to_owned(),
                status => format!(
                    "the session is {}; only a session that has started is archived",
                    status_word(status)
                ),
            }));
        }
        if session_repo::list_turns(&self.db.reader()?, session_id)?
            .iter()
            .any(|t| matches!(t.status, TurnStatus::Running | TurnStatus::Waiting))
        {
            return Err(RuntimeError::Refused(
                "a turn of the session is running or waiting; cancel it first".to_owned(),
            ));
        }
        // What it proposed to remember is decided below, with the rest of it.
        self.passes.end(session_id).await;
        let archived_from = session.status;
        let archived = self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::SessionArchived(SessionArchived {
                    session_id,
                    archived_from,
                    archived_by: by,
                    restore_id: None,
                }),
            )
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::ArchiveSession {
                session_id,
                archived_from,
            }],
        )?;
        // Archived, and nothing it held yet ended: a host stopped here ends
        // it as any stopped host's is ended, its grants swept and its leases
        // ended at the next start.
        oath_core::failpoint!("session.archived");
        // A closed session's work was consolidated by its close.
        let consolidation = self
            .end_held(
                by,
                &session,
                archived_from != SessionStatus::Completed,
                Some(archived.id),
                cancellation,
            )
            .await?;
        // The grants the session bounded end with it: an archived session's are
        // ended (`grant_sweep`).
        crate::grant_sweep::sweep_session(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            session_id,
            Some(archived.id),
        )?;
        // A quiescent point, taken once what the session held has ended, so it
        // names the kernel's last save, made as it closed.
        self.checkpoint_quiescent(session_id);
        self.read_after(session_id);
        Ok(Archived {
            archived_from,
            consolidation,
        })
    }

    /// Archive `session` for a restore of its folder, learning nothing
    /// (step 5): `session.archived` naming the restore, and then what the session holds ended
    /// as an archive ends it, its remote tasks asked to cancel, its servers, unrun children,
    /// scope questions and questions to its person ended, its kernel saved and closed, its
    /// processes and leases ended, and its grants swept, every change caused by the restore's
    /// `workspace.restore.started`; every grant still serving it is ended with the restore's
    /// completion (`crate::restores`). No consolidation, no extraction, no curation, and its
    /// root's working memory kept whole: an undo calls no model and learns nothing of the
    /// turns it undoes; the consolidation the session owes is paid later by idle
    /// consolidation, over the turns the undo keeps. The caller checked that no turn of it
    /// runs or waits.
    ///
    /// # Errors
    ///
    /// The store's error refusing the archive's commit, or a question's
    /// withdrawal or the grant sweep failing: the restore then rolls back.
    pub(crate) async fn archive_for_restore(
        &self,
        by: PrincipalId,
        session: &Session,
        restore_id: oath_core::ids::RestoreId,
        caused_by: EventId,
        cancellation: &Cancellation,
    ) -> RuntimeResult<()> {
        let session_id = session.id;
        if !session.status.may_be_archived() {
            return Err(RuntimeError::Refused(format!(
                "the session is {}; only a session that has started is archived",
                status_word(session.status)
            )));
        }
        // The archive about to commit: an `error` here stands for the store
        // refusing it.
        oath_core::failpoint!(
            "restore.archiving",
            |injected: oath_core::failpoint::Injected| RuntimeError::Store(
                oath_store::StoreError::Io {
                    path: "the session's archive".to_owned(),
                    source: injected.io_error("restore.archiving"),
                }
            )
        );
        let archived_from = session.status;
        let archived = self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::SessionArchived(SessionArchived {
                    session_id,
                    archived_from,
                    archived_by: by,
                    restore_id: Some(restore_id),
                }),
            )
            .principal(by)
            .session(session_id)
            .caused_by(caused_by)
            .build(),
            vec![StateMutation::ArchiveSession {
                session_id,
                archived_from,
            }],
        )?;
        // Archived, what it held being ended, its own restore point not
        // taken: a host killed here finds the endings swept as a killed
        // archive's are.
        oath_core::failpoint!("restore.archived");
        self.end_held(by, session, false, Some(caused_by), cancellation)
            .await?;
        crate::grant_sweep::sweep_session(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            session_id,
            Some(archived.id),
        )?;
        Ok(())
    }

    /// Unarchive a session as `by`, restoring the status it was archived
    /// from, with `session.unarchived`. Nothing the archive ended is restarted:
    /// a session resumed after it starts its kernel from its save and its
    /// servers anew, as any session's first use after a restart does.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s or not archived.
    pub fn unarchive_session(
        &self,
        by: PrincipalId,
        session_id: SessionId,
    ) -> RuntimeResult<SessionStatus> {
        let session = self.persons_session(by, session_id, "unarchive")?;
        let (SessionStatus::Archived, Some(restored)) = (session.status, session.archived_from)
        else {
            return Err(RuntimeError::Refused(format!(
                "the session is {}; only an archived session is unarchived",
                status_word(session.status)
            )));
        };
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::SessionUnarchived(SessionUnarchived {
                    session_id,
                    restored,
                    unarchived_by: by,
                }),
            )
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::UnarchiveSession {
                session_id,
                restored,
            }],
        )?;
        Ok(restored)
    }

    /// Whether a session that is let go of is read for what to remember after
    /// that, and not before: a model takes its time over it, which nobody waits
    /// for where the host lives on.
    fn reads_after(&self) -> bool {
        self.config.lives_on && self.memory.curates().is_some()
    }

    /// Have `session_id`, which was let go of, read for what to remember, where
    /// that was left for after.
    pub(super) fn read_after(&self, session_id: SessionId) {
        if self.reads_after() {
            self.passes.read_after(session_id, &self.memory);
        }
    }

    /// End what `session` holds, as a close and an archive do: its remote
    /// tasks, servers and unrun children, its scope questions and the questions
    /// it put to its person, its kernel, saved first, its processes, and its
    /// leases; and when `consolidate`, its work extracted, curated and
    /// consolidated, its root's working memory ended first, but for what
    /// [`Self::read_after`] is to do once it is let go of. Each change is
    /// caused by `caused_by` where it says so. Returns what consolidation did,
    /// if it did anything.
    pub(super) async fn end_held(
        &self,
        by: PrincipalId,
        session: &Session,
        consolidate: bool,
        caused_by: Option<EventId>,
        cancellation: &Cancellation,
    ) -> RuntimeResult<Option<crate::memory::Consolidation>> {
        let session_id = session.id;
        self.passes.end(session_id).await;
        // Every remote task it still follows is asked to cancel, while the
        // session still holds the credential to ask.
        self.cancel_remote_tasks(session_id).await?;
        // And every task it gave an agent program ends, paused or not, what each
        // changed kept as a change set; none is gone on from after, so its
        // conversation and its view go.
        self.end_programs_of(session_id, "its session ended")
            .await?;
        // A session's servers end with it.
        if let Some(extensions) = &self.extensions {
            extensions.close_session(session_id).await;
        }
        // No turn runs or waits, so a child still unended was admitted and
        // never run: it ends `CANCELLED` before its root does.
        self.cancel_children(&self.identity(session_id)?)?;

        self.memory.withdraw_questions(session_id)?;
        // A question to the person ends with the session that asked it.
        self.withdraw_person_questions(by, session_id, caused_by)?;
        if let Some(python) = &self.python {
            python.close(session_id).await;
        }
        self.browsers
            .end_all(
                Some(session_id),
                oath_core::browser::BrowserEndReason::Finished,
            )
            .await;
        self.supervisor.shutdown_session(session_id).await;
        self.loopbacks.end_session(session_id);
        let read_after = self.reads_after();
        let consolidation = if consolidate {
            if !read_after {
                self.memory
                    .extract_with_model(session_id, cancellation)
                    .await?;
                self.memory
                    .curate_with_model(session_id, cancellation)
                    .await?;
            }
            // The root's working memory ends with the session, whether or not
            // its task had: before the consolidation, so its expiry is inside
            // the range consolidated rather than after it.
            if let (Some(root), Some(task_id)) = (session.root_agent_id, session.current_task_id) {
                self.working_memory()
                    .expire_all(crate::working_memory::NoteOwner {
                        principal_id: session.principal_id,
                        session_id,
                        agent_id: root,
                        task_id,
                    })?;
            }
            if read_after {
                None
            } else {
                self.memory.consolidate(session_id)?
            }
        } else {
            None
        };
        // Nothing of the session holds a route past it.
        crate::leases::end_for_session(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            by,
            session_id,
        )?;
        Ok(consolidation)
    }

    /// Withdraw every question `session_id`'s root put to its person that is
    /// still pending, each with `session.question.withdrawn`: its session is
    /// closing or archived.
    fn withdraw_person_questions(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<usize> {
        let pending = question_repo::list_pending_for_session(&self.db.reader()?, session_id)?;
        for question in &pending {
            let mut event = NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::PersonQuestionWithdrawn(PersonQuestionWithdrawn {
                    question_id: question.id,
                }),
            )
            .principal(by)
            .session(session_id)
            .task(question.task_id)
            .agent(question.agent_id);
            if let Some(cause) = caused_by {
                event = event.caused_by(cause);
            }
            self.writer.commit(
                event.build(),
                vec![StateMutation::WithdrawPersonQuestion {
                    question_id: question.id,
                }],
            )?;
        }
        Ok(pending.len())
    }
}

/// A status as the person reads it, in the closed vocabulary's words.
fn status_word(status: SessionStatus) -> String {
    serde_json::to_value(status)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{status:?}"))
}
