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
//! - **A person's sign-in** to a remote MCP server a call needs. The call is
//!   held unsent, its operation `REQUESTED`, the hold recorded by
//!   `integration.sign_in.requested` naming it `from_code`, and it waits until
//!   the integration's `integration.signed_in` commits, the person declines
//!   (`integration.sign_in.declined` naming it), the wait lapses
//!   ([`SIGN_IN_LIFETIME`]) or its execution ends first. The time waited is not
//!   counted against the execution's timeout, as an answer's is not.
//!
//! The second and third count against the execution's timeout, since no
//! person is being waited for. Each wakes from what moves it: an answer,
//! a sign-in or a decline, a child's or a remote task's change, or a
//! process's end, committed by this host and heard on its ledger's bus;
//! and, for what another process commits, an answer given by `oath
//! approval resolve` or a sign-in or decline by `oath extension login`
//! beside an embedded command, by looking at the store every
//! [`ANSWER_POLL`].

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
///
/// A call waiting for its person's sign-in looks as often, for the same
/// reasons (**Provisional**, poll): a sign-in or decline another process
/// commits, `oath extension login` at the person's terminal or a daemon's
/// client, is found within it, sooner than a daemon's `SIGN_IN_POLL` finds one
/// for a waiting turn, and its lapse is noticed.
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

/// A sign-in a call inside an execution waits on, told to a host whose
/// person reads its terminal (a command-line host "prints the integration, the
/// address-free command that signs in and the one that declines"). A daemon's
/// clients are told by `integration.sign_in.requested`, as for a turn's held
/// call. Never a token, an address or a scope's consent text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingSignIn {
    /// The session whose execution waits.
    pub session_id: SessionId,
    /// The held call.
    pub operation_id: OperationId,
    /// The tool the call is of, by its local name.
    pub tool: String,
    /// The integration whose sign-in it waits for.
    pub integration_id: oath_core::ids::ExtensionId,
    /// The integration's configured name, which `oath extension login`
    /// takes.
    pub integration: String,
}

/// How a host's executions wait.
#[derive(Debug)]
pub struct ExecutionWaits {
    /// Whether a person may be asked: false on a host with none, an
    /// evaluation lab's, where a call that needs an approval raises
    /// `approval_required` at once, as it did, and one that needs a sign-in
    /// raises `sign_in_required`.
    asks_a_person: bool,
    told: tokio::sync::broadcast::Sender<WaitingQuestion>,
    told_sign_ins: tokio::sync::broadcast::Sender<WaitingSignIn>,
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
            told_sign_ins: tokio::sync::broadcast::Sender::new(Self::TOLD_BUFFER),
        }
    }

    /// Whether a call that needs an approval, or a sign-in, may wait for a
    /// person here.
    #[must_use]
    pub const fn asks_a_person(&self) -> bool {
        self.asks_a_person
    }

    /// Hear each sign-in a call inside an execution starts to wait on.
    #[must_use]
    pub fn subscribe_sign_ins(&self) -> tokio::sync::broadcast::Receiver<WaitingSignIn> {
        self.told_sign_ins.subscribe()
    }

    /// Tell whoever listens of a sign-in waited on; no one listening is no
    /// failure.
    pub(crate) fn tell_sign_in(&self, sign_in: WaitingSignIn) {
        let _ = self.told_sign_ins.send(sign_in);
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

/// How long a call from code waits for its person to sign in before the
/// wait lapses.
///
/// **Provisional**, number: an approval's lapse
/// ([`oath_execution::APPROVAL_LIFETIME`]), so a person is given as long to
/// sign in as to answer a question, a day covering one who steps away
/// overnight. The time is not counted against the execution's timeout, so it is
/// the only bound on how long the execution waits. Held to the approval's by a
/// test rather than defined from it, so a change to either is a decision about
/// both.
pub const SIGN_IN_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// How a sign-in a call from code waited on was settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignInSettled {
    /// The integration's `integration.signed_in` committed after the hold:
    /// the call is prepared again.
    SignedIn,
    /// The person declined: an `integration.sign_in.declined` naming the
    /// call committed after the hold.
    Declined,
    /// [`SIGN_IN_LIFETIME`] passed with neither.
    Lapsed,
    /// The execution ended first: its time, its turn's cancellation or
    /// interrupt, a person's restart of its kernel, or its kernel's end.
    Stopped,
}

/// A call held for its person's sign-in, as [`sign_in`] waits on it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeldSignIn {
    /// The session whose stream a decline is recorded on.
    pub(crate) session_id: SessionId,
    /// The held call.
    pub(crate) operation_id: OperationId,
    /// The integration it waits for.
    pub(crate) integration_id: oath_core::ids::ExtensionId,
    /// Its hold's place in the ledger: a decline counts only after it.
    pub(crate) held_seq: oath_core::event::GlobalSeq,
    /// From where a sign-in counts: no later than the need was found, so a
    /// sign-in committed between finding it and committing the hold still
    /// wakes the call, and after every sign-in that already woke the call
    /// once (`crate::session::code_hold_since`).
    pub(crate) since: oath_core::event::GlobalSeq,
    /// When it was held, from which it lapses.
    pub(crate) held_at: oath_core::time::Timestamp,
}

/// Wait until the sign-in `held` waits on is settled, or `stop`, reading the
/// store each time something may have moved it: a sign-in or decline this host
/// commits, heard on its ledger's bus, or one another process commits, found
/// within [`ANSWER_POLL`]. A sign-in and a decline both after the hold settle
/// it by whichever came first, so a decline a person gave once signed in, or
/// the reverse, is read as they gave them.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) async fn sign_in(
    writer: &EventWriter,
    clock: &dyn Clock,
    held: HeldSignIn,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> RuntimeResult<SignInSettled> {
    let mut bus = writer.subscribe();
    loop {
        if let Some(settled) = sign_in_settled(writer, held)? {
            return Ok(settled);
        }
        if clock.now() >= held.held_at.saturating_add(SIGN_IN_LIFETIME) {
            return Ok(SignInSettled::Lapsed);
        }
        if *stop.borrow() {
            return Ok(SignInSettled::Stopped);
        }
        something_changes(&mut bus, stop, |event| about_sign_in(event, held)).await;
    }
}

/// Whether `held`'s integration was signed in to since `held.since`, or
/// its call declined after its hold, read from the store: whichever came
/// first.
fn sign_in_settled(writer: &EventWriter, held: HeldSignIn) -> RuntimeResult<Option<SignInSettled>> {
    use oath_core::event::{EventType, StreamRef};
    use oath_store::EventStore as _;
    let store = oath_store::SqliteEventStore::from_writer(writer);
    let signed_in = store
        .read(&oath_store::EventQuery {
            stream: Some(StreamRef::extension(held.integration_id)),
            after_global_seq: Some(held.since),
            event_type: Some(
                EventType::new("integration.signed_in")
                    .expect("a built-in event type name is valid"),
            ),
            limit: Some(1),
            ..oath_store::EventQuery::default()
        })?
        .first()
        .map(|event| event.global_seq);
    let declined = store
        .read(&oath_store::EventQuery {
            stream: Some(StreamRef::session(held.session_id)),
            after_global_seq: Some(held.held_seq),
            event_type: Some(
                EventType::new("integration.sign_in.declined")
                    .expect("a built-in event type name is valid"),
            ),
            ..oath_store::EventQuery::default()
        })?
        .into_iter()
        .find(|event| {
            matches!(&event.payload, DomainEvent::IntegrationSignInDeclined(declined)
                if declined.operation_ids.contains(&held.operation_id))
        })
        .map(|event| event.global_seq);
    Ok(match (signed_in, declined) {
        (Some(signed), Some(declined)) if declined < signed => Some(SignInSettled::Declined),
        (Some(_), _) => Some(SignInSettled::SignedIn),
        (None, Some(_)) => Some(SignInSettled::Declined),
        (None, None) => None,
    })
}

/// Whether `event` may settle `held`: its integration's sign-in, or a
/// decline naming its call.
fn about_sign_in(event: &EventEnvelope, held: HeldSignIn) -> bool {
    match &event.payload {
        DomainEvent::IntegrationSignedIn(signed) => signed.extension_id == held.integration_id,
        DomainEvent::IntegrationSignInDeclined(declined) => {
            declined.operation_ids.contains(&held.operation_id)
        }
        _ => false,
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

    // ("Provisional, an approval's lapse"): a person is given as long to sign
    // in as to answer a question, and a change to either is a decision about
    // both.
    #[test]
    fn a_sign_in_from_code_lapses_after_an_approvals_lifetime_a_day() {
        assert_eq!(SIGN_IN_LIFETIME, Duration::from_secs(24 * 60 * 60));
        assert_eq!(SIGN_IN_LIFETIME, oath_execution::APPROVAL_LIFETIME);
    }

    // A host whose person reads its terminal is told of each sign-in a call
    // inside an execution waits on, naming the integration and the call and
    // never a token.
    #[tokio::test]
    async fn a_host_is_told_each_sign_in_an_execution_waits_on() {
        let waits = ExecutionWaits::new(true);
        let mut heard = waits.subscribe_sign_ins();
        let ids = oath_core::ids::SeededIds::new(6);
        let ids: &dyn oath_core::ids::IdSource = &ids;
        let sign_in = WaitingSignIn {
            session_id: ids.next(),
            operation_id: ids.next(),
            tool: "mcp.tracker.get_issue".to_owned(),
            integration_id: ids.next(),
            integration: "tracker".to_owned(),
        };
        waits.tell_sign_in(sign_in.clone());
        assert_eq!(heard.recv().await.unwrap(), sign_in);
    }

    /// The next identity `ids` mints.
    fn next<T: oath_core::ids::TypedId>(ids: &oath_core::ids::SeededIds) -> T {
        let ids: &dyn oath_core::ids::IdSource = ids;
        ids.next()
    }

    /// A store, its writer and a clock, and a call held in it: what
    /// [`sign_in`] reads.
    struct Held {
        _dir: tempfile::TempDir,
        writer: oath_store::EventWriter,
        clock: std::sync::Arc<oath_core::time::FixedClock>,
        held: HeldSignIn,
        ids: oath_core::ids::SeededIds,
    }

    impl Held {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let db = std::sync::Arc::new(
                oath_store::Database::open(oath_store::DatabaseConfig::new(
                    dir.path().join("state.db"),
                ))
                .unwrap(),
            );
            let clock = std::sync::Arc::new(oath_core::time::FixedClock::new(
                oath_core::time::Timestamp::UNIX_EPOCH,
                1_000_000,
            ));
            let writer = oath_store::EventWriter::new(db, clock.clone(), 16);
            let ids = oath_core::ids::SeededIds::new(20);
            let session_id: SessionId = next(&ids);
            let operation_id: OperationId = next(&ids);
            let integration_id: oath_core::ids::ExtensionId = next(&ids);
            let mut lab = Self {
                _dir: dir,
                writer,
                clock,
                held: HeldSignIn {
                    session_id,
                    operation_id,
                    integration_id,
                    held_seq: oath_core::event::GlobalSeq::new(0),
                    since: oath_core::event::GlobalSeq::new(0),
                    held_at: oath_core::time::Timestamp::UNIX_EPOCH,
                },
                ids,
            };
            // A sign-in and a decline before the hold, which never count.
            lab.signed_in(integration_id);
            lab.declined(&[operation_id]);
            let hold = lab.commit(
                oath_core::event::StreamRef::session(session_id),
                DomainEvent::IntegrationSignInRequested(
                    oath_core::event::IntegrationSignInRequested {
                        integration_id,
                        operation_id,
                        turn_id: next(&lab.ids),
                        agent_id: next(&lab.ids),
                        tool: "mcp.tracker.get_issue".to_owned(),
                        from_code: true,
                    },
                ),
            );
            lab.held.held_seq = hold.global_seq;
            lab.held.since = hold.global_seq;
            lab.held.held_at = hold.occurred_at;
            lab
        }

        fn commit(
            &self,
            stream: oath_core::event::StreamRef,
            payload: DomainEvent,
        ) -> oath_core::event::EventEnvelope {
            use oath_core::time::Clock as _;
            self.writer
                .commit(
                    oath_core::event::NewEvent::builder(stream, self.clock.now(), payload).build(),
                    Vec::new(),
                )
                .unwrap()
        }

        fn signed_in(&self, extension_id: oath_core::ids::ExtensionId) {
            self.commit(
                oath_core::event::StreamRef::extension(extension_id),
                DomainEvent::IntegrationSignedIn(oath_core::event::IntegrationSignedIn {
                    extension_id,
                    issuer: "https://auth.example.com".to_owned(),
                    scopes: Vec::new(),
                    expires_at: None,
                    signed_in_by: oath_core::principal::LOCAL_USER,
                }),
            );
        }

        fn declined(&self, operation_ids: &[OperationId]) {
            self.commit(
                oath_core::event::StreamRef::session(self.held.session_id),
                DomainEvent::IntegrationSignInDeclined(
                    oath_core::event::IntegrationSignInDeclined {
                        integration_id: self.held.integration_id,
                        operation_ids: operation_ids.to_vec(),
                        declined_by: oath_core::principal::LOCAL_USER,
                    },
                ),
            );
        }

        fn settled(&self) -> Option<SignInSettled> {
            sign_in_settled(&self.writer, self.held).unwrap()
        }
    }

    // A call held for a sign-in is settled only by what comes after its hold:
    // its own integration's sign-in, or a decline naming it; another
    // integration's sign-in and a decline naming other calls leave it held.
    #[test]
    fn a_held_call_is_settled_only_by_its_integrations_sign_in_or_a_decline_naming_it_after_its_hold()
     {
        let lab = Held::new();
        assert_eq!(
            lab.settled(),
            None,
            "what came before the hold never counts"
        );
        lab.signed_in(next(&lab.ids));
        lab.declined(&[next(&lab.ids)]);
        assert_eq!(lab.settled(), None);
        lab.signed_in(lab.held.integration_id);
        assert_eq!(lab.settled(), Some(SignInSettled::SignedIn));
        let lab = Held::new();
        lab.declined(&[next(&lab.ids), lab.held.operation_id]);
        assert_eq!(lab.settled(), Some(SignInSettled::Declined));
    }

    // A sign-in counts from where the call's need could first have been found,
    // so one committed after the call's request and before its hold settles the
    // wait, `wait_of` counts one for the model's call; a decline still counts
    // only after the hold, which is what it names.
    #[test]
    fn a_sign_in_between_a_calls_request_and_its_hold_settles_it_and_a_decline_does_not() {
        let mut lab = Held::new();
        lab.held.since = oath_core::event::GlobalSeq::new(0);
        assert_eq!(
            lab.settled(),
            Some(SignInSettled::SignedIn),
            "the sign-in before the hold, since the request, counts"
        );
        let mut lab = Held::new();
        let events = {
            use oath_store::EventStore as _;
            oath_store::SqliteEventStore::from_writer(&lab.writer)
                .read(&oath_store::EventQuery::default())
                .unwrap()
        };
        // Since the sign-in and before the decline: the decline before the
        // hold alone is left, and it never counts.
        lab.held.since = events[0].global_seq;
        assert_eq!(lab.settled(), None);
    }

    // ("Declined", "Woken"): a sign-in and a decline both after the hold settle
    // it by whichever came first, as the person gave them.
    #[test]
    fn a_sign_in_and_a_decline_after_a_hold_settle_it_by_whichever_came_first() {
        let lab = Held::new();
        lab.declined(&[lab.held.operation_id]);
        lab.signed_in(lab.held.integration_id);
        assert_eq!(lab.settled(), Some(SignInSettled::Declined));
        let lab = Held::new();
        lab.signed_in(lab.held.integration_id);
        lab.declined(&[lab.held.operation_id]);
        assert_eq!(lab.settled(), Some(SignInSettled::SignedIn));
    }

    // ("The clock", "Ending first"): a wait lapses by the host's clock a day
    // after its hold, and not before; an execution that ends first stops it.
    #[tokio::test]
    async fn a_sign_in_wait_lapses_a_day_after_its_hold_by_the_hosts_clock_or_stops_first() {
        let lab = Held::new();
        let (stopping, mut stop) = tokio::sync::watch::channel(false);
        lab.clock.advance(SIGN_IN_LIFETIME - Duration::from_secs(1));
        let waiting = sign_in(&lab.writer, lab.clock.as_ref(), lab.held, &mut stop);
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(ANSWER_POLL * 2, &mut waiting)
                .await
                .is_err(),
            "not yet a day"
        );
        lab.clock.advance(Duration::from_secs(2));
        assert_eq!(waiting.await.unwrap(), SignInSettled::Lapsed);

        let lab = Held::new();
        let mut stop = stopping.subscribe();
        stopping.send(true).unwrap();
        assert_eq!(
            sign_in(&lab.writer, lab.clock.as_ref(), lab.held, &mut stop)
                .await
                .unwrap(),
            SignInSettled::Stopped
        );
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
