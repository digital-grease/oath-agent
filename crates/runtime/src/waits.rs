//! Waiting inside an execution.
//!
//! A call an execution's code makes that the model's call of the same tool
//! would hold its turn for waits instead inside the execution, never in the
//! turn: the turn is `RUNNING` while its execution is in flight, and writes
//! no `turn.waiting`. Three things are waited for:
//!
//! - **A person's answer.** The call's question is raised as a direct
//!   call's is, `approval.requested` to the session's clients, its operation
//!   `REQUESTED`; the call waits until the question is answered, lapses
//!   or is withdrawn, or until its execution ends first, which withdraws it.
//!   The time waited is not counted against the execution's timeout
//!   ([`oath_execution::python::kernel::PersonClock`]). A host with no person
//!   to ask, an evaluation lab's, raises `approval_required` at once
//!   ([`ExecutionWaits::asks_a_person`]).
//! - **Children and remote tasks** a join names, which run while their
//!   parent's code waits for them, as they run while its turn waits.
//! - **Processes** a `ProcessHandle.wait()` names.
//!
//! The second and third count against the execution's timeout, since no
//! person is being waited for. Each wakes from what moves it: an answer,
//! a child's or a remote task's change, or a process's end, committed by
//! this host and heard on its ledger's bus; and, for what another process
//! commits, an answer given by `oath approval resolve` beside an embedded
//! command, by looking at the store every [`ANSWER_POLL`].

use std::time::Duration;

use oath_core::capability::{ApprovalResolution, ApprovalStatus};
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{ApprovalRequestId, OperationId, SessionId};
use oath_core::time::Clock;
use oath_store::{CommittedEvent, EventWriter};

use crate::error::{RuntimeError, RuntimeResult};

/// How often a call waiting inside an execution looks at the store for what
/// it waits on.
///
/// **Provisional**, number: quick to a person answering from another terminal,
/// and nothing to the store, one indexed read a quarter of a second. A daemon's
/// call hears an answer at once, from its commit on the ledger's bus; this is
/// how an embedded command hears one another process committed, and how any
/// wait notices a question's time has passed.
pub const ANSWER_POLL: Duration = Duration::from_millis(250);

/// A question a call inside an execution waits on, told to a host whose
/// person reads its terminal (an embedded command "prints the question and the
/// `oath approval resolve` line that answers it"). A daemon's clients are told
/// by `approval.requested`, as for any question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingQuestion {
    /// The session whose execution waits.
    pub session_id: SessionId,
    /// The question.
    pub approval_id: ApprovalRequestId,
    /// The call it holds.
    pub operation_id: OperationId,
    /// The tool the call is of.
    pub tool: String,
    /// The capability asked about.
    pub capability: String,
    /// What the person is asked, concretely.
    pub reason: String,
    /// The taint it is asked for, when the built-in taint rule asked it,
    /// which is then answered once, for its task, or denied.
    pub taint: Option<oath_core::task::TaintKind>,
}

/// How a host's executions wait.
#[derive(Debug)]
pub struct ExecutionWaits {
    /// Whether a person may be asked: false on a host with none, an
    /// evaluation lab's, where a call that needs an approval raises
    /// `approval_required` at once, as it did before the fifth unit.
    asks_a_person: bool,
    told: tokio::sync::broadcast::Sender<WaitingQuestion>,
}

impl ExecutionWaits {
    /// How many questions a slow listener may fall behind by before it
    /// misses one. **Provisional**: one execution asks one at a time, so a
    /// handful covers every session of a host.
    const TOLD_BUFFER: usize = 16;

    pub(crate) fn new(asks_a_person: bool) -> Self {
        Self {
            asks_a_person,
            told: tokio::sync::broadcast::Sender::new(Self::TOLD_BUFFER),
        }
    }

    /// Whether a call that needs an approval may wait for a person here.
    #[must_use]
    pub const fn asks_a_person(&self) -> bool {
        self.asks_a_person
    }

    /// Hear each question a call inside an execution starts to wait on.
    #[must_use]
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<WaitingQuestion> {
        self.told.subscribe()
    }

    /// Tell whoever listens; no one listening is no failure.
    pub(crate) fn tell(&self, question: WaitingQuestion) {
        let _ = self.told.send(question);
    }
}

/// How the question a call waited on was settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Allowed, in any of the ways a person allows.
    Granted,
    /// Denied.
    Denied,
    /// Its time passed with no answer.
    Lapsed,
    /// Withdrawn by someone else: a cancellation of the session's waiting
    /// work, or a host's recovery.
    Withdrawn,
    /// The execution ended first: its time, its turn's cancellation, a
    /// person's restart of its kernel, or its kernel's end. The question
    /// stands until the caller withdraws it.
    Stopped,
}

/// Wait for `approval_id`'s answer, or for `stop`.
///
/// A question past its time is expired here, as an answer arriving late
/// would expire it (`ApprovalDesk::resolve`), since nothing else watches
/// the clock for a call that waits inside an execution.
///
/// # Errors
///
/// Returns the store's error, and [`RuntimeError::NotFound`] for a question
/// that is not recorded.
pub(crate) async fn answer(
    writer: &EventWriter,
    desk: &oath_execution::ApprovalDesk,
    clock: &dyn Clock,
    approval_id: ApprovalRequestId,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> RuntimeResult<Answer> {
    let mut bus = writer.subscribe();
    loop {
        let request =
            oath_store::repository::approval::get(&writer.database().reader()?, approval_id)?
                .ok_or_else(|| RuntimeError::NotFound(format!("approval request {approval_id}")))?;
        match request.status {
            ApprovalStatus::Pending => {
                if request.expires_at.is_some_and(|at| at <= clock.now()) {
                    match desk.expire(approval_id) {
                        Ok(()) | Err(oath_execution::ApprovalError::NotPending { .. }) => {}
                        Err(oath_execution::ApprovalError::Store(error)) => {
                            return Err(error.into());
                        }
                        Err(other) => return Err(RuntimeError::Refused(other.to_string())),
                    }
                    continue;
                }
            }
            ApprovalStatus::Resolved => {
                return Ok(if request.resolution == Some(ApprovalResolution::Denied) {
                    Answer::Denied
                } else {
                    Answer::Granted
                });
            }
            ApprovalStatus::Expired => return Ok(Answer::Lapsed),
            ApprovalStatus::Cancelled => return Ok(Answer::Withdrawn),
        }
        if *stop.borrow() {
            return Ok(Answer::Stopped);
        }
        something_changes(&mut bus, stop, |event| about_question(event, approval_id)).await;
    }
}

/// Whether `event` settles `approval_id`.
fn about_question(event: &EventEnvelope, approval_id: ApprovalRequestId) -> bool {
    match &event.payload {
        DomainEvent::ApprovalGranted(granted) => granted.approval_id == approval_id,
        DomainEvent::ApprovalDenied(denied) => denied.approval_id == approval_id,
        DomainEvent::ApprovalExpired(expired) => expired.approval_id == approval_id,
        DomainEvent::ApprovalCancelled(cancelled) => cancelled.approval_id == approval_id,
        _ => false,
    }
}

/// Wait until something may have moved what a call waits on: a committed
/// event `matters` says may have, [`ANSWER_POLL`] passing, or `stop`
/// changing. The caller looks again at what it waits on, so a wake for
/// nothing costs a read; one missed costs at most [`ANSWER_POLL`].
pub(crate) async fn something_changes(
    bus: &mut tokio::sync::broadcast::Receiver<CommittedEvent>,
    stop: &mut tokio::sync::watch::Receiver<bool>,
    matters: impl Fn(&EventEnvelope) -> bool,
) {
    let poll = tokio::time::sleep(ANSWER_POLL);
    tokio::pin!(poll);
    loop {
        tokio::select! {
            () = &mut poll => return,
            changed = stop.changed() => {
                if changed.is_err() {
                    (&mut poll).await;
                }
                return;
            }
            received = bus.recv() => match received {
                Ok(event) if matters(&event) => return,
                Ok(_) => {}
                // Fell behind: what it missed may matter.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => return,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    (&mut poll).await;
                    return;
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ("Provisional: every 250 milliseconds"): the number is.
    #[test]
    fn an_embedded_command_looks_for_its_answer_every_quarter_second() {
        assert_eq!(ANSWER_POLL, Duration::from_millis(250));
    }

    // A host with no person never asks one, and one with a person is told of
    // each question a call waits on.
    #[tokio::test]
    async fn a_host_is_told_each_question_an_execution_waits_on() {
        let waits = ExecutionWaits::new(true);
        assert!(waits.asks_a_person());
        assert!(!ExecutionWaits::new(false).asks_a_person());
        let mut heard = waits.subscribe();
        let ids = oath_core::ids::SeededIds::new(5);
        let ids: &dyn oath_core::ids::IdSource = &ids;
        let question = WaitingQuestion {
            session_id: ids.next(),
            approval_id: ids.next(),
            operation_id: ids.next(),
            tool: "inspect.file".to_owned(),
            capability: "filesystem.read".to_owned(),
            reason: "read src/lib.rs".to_owned(),
            taint: None,
        };
        waits.tell(question.clone());
        assert_eq!(heard.recv().await.unwrap(), question);
    }
}
