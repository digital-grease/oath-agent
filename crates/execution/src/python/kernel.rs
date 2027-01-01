//! The host's end of a kernel.
//!
//! A [`Kernel`] is a launched kernel process and the channel to it. It knows
//! the protocol and nothing about sessions, events or authority: what a host
//! call may do is the caller's [`HostCallHandler`]'s to decide and record, so
//! the kernel's calls go through exactly the machinery a direct tool's do, and
//! what is recorded about a kernel is the runtime's.
//!
//! # Interrupts
//!
//! A timeout, a cancellation or a person's restart of the kernel sends
//! `interrupt`, which the kernel raises in the executing code as
//! `KeyboardInterrupt`. A kernel that has not finished the execution
//! [`INTERRUPT_GRACE`] later is unresponsive: the caller stops it and starts
//! another, and what the execution had received until then is kept, partial
//! ([`KernelError::Unresponsive`]).
//!
//! # An earlier execution's threads
//!
//! A host call is answered only while the execution that made it runs, and
//! a thread carries the execution it was started in, as an asyncio task
//! does: a call from one an ended execution left running is refused, in the
//! words a task's is. What such a thread writes to Python's own streams the
//! kernel stamps with its execution, and the host drops it wherever it reads
//! it, counting its lines for the next execution's result
//! ([`Execution::late_output_dropped`]). What it displays the kernel sends only
//! as an empty frame naming its execution, which the display assembly refuses
//! and counts as naming another execution, nothing of it kept. What is written
//! to a descriptor directly, by a subprocess or native code, cannot be
//! attributed and is the running execution's (residual). An execution's result
//! names the host calls it made that failed ([`Execution::failed_calls`]).

use std::time::Duration;

use super::display::{Assembly, Display, Displays, Kept};
use super::protocol::{
    Catalog, ChannelError, FrameReader, FrameWriter, FromKernel, HostCallError, PROTOCOL_VERSION,
    ToKernel, WireSkipped,
};
use crate::background::{ChannelControl, Channelled};
use crate::capability::dispatch::{Printing, from_a_line};
use crate::supervisor::NEWEST_BYTES;
use oath_core::ids::ProcessId;

/// How long a kernel has to announce itself.
///
/// **Provisional.** IPython imports in well under a second on the development
/// host; ten seconds allows a loaded one, and a kernel slower than that is
/// not going to serve a turn.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an interrupted execution has to finish before its kernel is
/// unresponsive.
///
/// **Provisional.** Long enough for `finally` blocks and a flush; a loop in C
/// that never checks for signals is what it exists to catch.
pub const INTERRUPT_GRACE: Duration = Duration::from_secs(5);

/// The most of each output stream an execution keeps.
///
/// **Provisional**, as the supervisor's
/// [`crate::supervisor::MAX_CAPTURED_OUTPUT_BYTES`] is.
pub const MAX_EXECUTION_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// The size of each piece a document is sent to a kernel in.
///
/// **Provisional.** A quarter of the channel's frame bound
/// ([`super::protocol::MAX_FRAME_BYTES`]): JSON escaping at most doubles the
/// characters a saved document holds, so a piece and its envelope fit a frame.
const RESTORE_CHUNK_BYTES: usize = 256 * 1024;

/// How long a kernel has to save or restore a namespace.
///
/// **Provisional.** A namespace at its bound encodes in well under a second;
/// a kernel still busy after this is running code it should not be (code that
/// claimed to finish and did not), and is given up on as unresponsive.
pub const SAVE_TIMEOUT: Duration = Duration::from_secs(30);

/// How much a saved document may exceed the bound it was asked for: its
/// envelope and names. A kernel that sends more is not keeping to the bound,
/// and the host stops reading rather than hold what it sends.
const DOCUMENT_SLACK_BYTES: u64 = 64 * 1024;

/// Why a kernel could not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    /// The channel failed.
    #[error(transparent)]
    Channel(#[from] ChannelError),
    /// It did not announce itself in time, or announced something this host
    /// does not speak.
    #[error("the kernel did not start: {0}")]
    DidNotStart(String),
    /// It did not finish an interrupted execution in time, or a save or a
    /// restore.
    #[error("the kernel did not answer an interrupt within {}s", INTERRUPT_GRACE.as_secs())]
    Unresponsive {
        /// What an execution had received before its kernel stopped
        /// answering: its output, its displays and its calls so far, kept
        /// and said to be partial. `None` for a save or a restore.
        partial: Option<Box<Execution>>,
    },
    /// It answered with something that was not the answer asked for.
    #[error("the kernel broke the protocol: {0}")]
    Protocol(String),
}

/// What a kernel announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Its protocol version.
    pub protocol: String,
    /// Its CPython version.
    pub runtime_version: String,
    /// Its package fingerprint.
    pub package_fingerprint: String,
}

/// Why an execution was interrupted, when it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interrupted {
    /// It ran past its timeout.
    Timeout,
    /// The turn it served was cancelled.
    Cancelled,
    /// A person asked for its kernel to be restarted
    /// ([`Kernel::interrupt_for_restart`]).
    Restarted,
}

/// How an execution went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Execution {
    /// `ok`, `error` or `interrupted`, as the kernel said; `unresponsive`
    /// for what [`KernelError::Unresponsive`] keeps of an execution whose
    /// kernel stopped answering before it said.
    pub status: String,
    /// Why the host interrupted it, if it did.
    pub interrupted: Option<Interrupted>,
    /// Standard output, up to [`MAX_EXECUTION_OUTPUT_BYTES`].
    pub stdout: String,
    /// Bytes of standard output produced, kept or not.
    pub stdout_total: u64,
    /// Standard error, likewise.
    pub stderr: String,
    /// Bytes of standard error produced.
    pub stderr_total: u64,
    /// The repr of the final expression's value.
    pub result: Option<String>,
    /// The exception, its message and its traceback, when it raised.
    pub error: Option<(String, String, String)>,
    /// The namespace's catalog afterwards.
    pub catalog: Catalog,
    /// How many host calls it made.
    pub host_calls: u32,
    /// What it displayed: each display kept, as the handler stored it, and
    /// what was dropped or refused.
    pub displays: Displays,
    /// The host calls it made that failed, each by its method and the
    /// first line of its error, so a refusal the code caught is not read as
    /// success: the first [`MAX_FAILED_CALLS_NAMED`], in the order they failed.
    pub failed_calls: Vec<FailedCall>,
    /// How many more of its host calls failed than
    /// [`Execution::failed_calls`] names.
    pub failed_calls_unnamed: u64,
    /// How many lines an earlier execution's thread wrote to Python's own
    /// streams, dropped rather than taken for any execution's output, since
    /// the execution before this one ended. Absent when none was.
    pub late_output_dropped: Option<u64>,
}

impl Execution {
    /// Name a host call that failed, `<service>.<method>` and its error's
    /// first line, or count it past [`MAX_FAILED_CALLS_NAMED`].
    fn call_failed(&mut self, service: &str, method: &str, error: &HostCallError) {
        if self.failed_calls.len() >= MAX_FAILED_CALLS_NAMED {
            self.failed_calls_unnamed += 1;
            return;
        }
        let line = error.message.lines().next().unwrap_or_default();
        let line = match line.char_indices().nth(FAILED_CALL_ERROR_CHARS) {
            Some((end, _)) => format!("{}…", &line[..end]),
            None => line.to_owned(),
        };
        self.failed_calls.push(FailedCall {
            method: format!("{service}.{method}"),
            error: line,
        });
    }
}

/// How many of an execution's failed host calls its result names, the rest
/// counted.
///
/// **Provisional**: enough to see that a write was refused, and few enough that
/// a loop of failing calls cannot crowd out the rest of the observation.
pub const MAX_FAILED_CALLS_NAMED: usize = 8;

/// How much of a failed call's first line its result keeps, in characters.
///
/// **Provisional**: a line's worth, which holds every refusal this host
/// words; a longer one, an MCP server's own error text, is cut with a mark
/// rather than let one call take the observation.
pub const FAILED_CALL_ERROR_CHARS: usize = 200;

/// What an earlier execution's thread wrote to Python's own streams, which
/// the kernel stamps with the execution the thread was started in and the
/// host drops wherever it reads it, counted by lines until the next
/// execution's result says how many.
#[derive(Debug, Default)]
struct LateOutput {
    /// Lines ended, on either stream.
    lines: u64,
    /// Whether the last of what was dropped on each stream, standard
    /// output and standard error, ended part way through a line, which is
    /// counted as one once it is said.
    open: [bool; 2],
}

impl LateOutput {
    fn dropped(&mut self, stream: usize, text: &str) {
        if text.is_empty() {
            return;
        }
        self.lines += text.matches('\n').count() as u64;
        self.open[stream] = !text.ends_with('\n');
    }

    /// How many lines were dropped since this was last taken, none as
    /// absent.
    fn take(&mut self) -> Option<u64> {
        let lines = self.lines + self.open.iter().filter(|open| **open).count() as u64;
        *self = Self::default();
        (lines > 0).then_some(lines)
    }
}

/// A host call an execution made that failed, as its result names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedCall {
    /// The call's method, as `<service>.<method>`.
    pub method: String,
    /// The first line of its error.
    pub error: String,
}

/// A saved namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// The `oath.kernel.snapshot/1` document.
    pub document: String,
    /// The names saved.
    pub variables: Vec<String>,
    /// The names skipped, with why.
    pub skipped: Vec<WireSkipped>,
    /// Names neither saved nor listed: past the kernel's listing bound.
    pub unlisted: u64,
}

/// A restore's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The names restored.
    pub restored: Vec<String>,
    /// The names dropped, with why.
    pub dropped: Vec<WireSkipped>,
    /// Why nothing was restored, when the kernel could not read the document.
    /// Its namespace is as it was, and its channel whole.
    pub failure: Option<String>,
}

/// How long an execution's calls have waited for a person, and whether one
/// waits now: time spent waiting for a person's answer is added to the
/// execution's deadline, and nothing else is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PersonWaits {
    /// When the wait now under way began, if one is.
    pub since: Option<tokio::time::Instant>,
    /// The waits that have ended, in all.
    pub waited: Duration,
}

/// The clock a handler keeps of its waits for a person, which an execution
/// reads to move its deadline ([`HostCallHandler::person_waits`]).
#[derive(Debug)]
pub struct PersonClock(tokio::sync::watch::Sender<PersonWaits>);

impl Default for PersonClock {
    fn default() -> Self {
        Self(tokio::sync::watch::Sender::new(PersonWaits::default()))
    }
}

impl PersonClock {
    /// A clock that has counted nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A wait for a person begins. A second begin while one is under way
    /// changes nothing.
    pub fn begin(&self) {
        self.0.send_modify(|waits| {
            if waits.since.is_none() {
                waits.since = Some(tokio::time::Instant::now());
            }
        });
    }

    /// The wait under way, if one is, ends, and its time is counted.
    pub fn end(&self) {
        self.0.send_modify(|waits| {
            if let Some(since) = waits.since.take() {
                waits.waited += since.elapsed();
            }
        });
    }

    /// What it has counted.
    #[must_use]
    pub fn read(&self) -> PersonWaits {
        *self.0.borrow()
    }

    /// A receiver an execution watches.
    #[must_use]
    pub fn watch(&self) -> tokio::sync::watch::Receiver<PersonWaits> {
        self.0.subscribe()
    }
}

/// Wait until an execution's time, `timeout` from `started`, runs out, its
/// time waiting for a person not counted: while a wait is under way the
/// deadline does not pass, and once it ends the deadline has moved by its
/// length. Without a clock, `started + timeout` alone.
async fn time_runs_out(
    deadline: tokio::time::Instant,
    person: &mut Option<tokio::sync::watch::Receiver<PersonWaits>>,
) {
    let Some(person) = person.as_mut() else {
        tokio::time::sleep_until(deadline).await;
        return;
    };
    loop {
        let waits = *person.borrow_and_update();
        if waits.since.is_some() {
            // A person is being waited for: no time runs out meanwhile.
            if person.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
            continue;
        }
        tokio::select! {
            () = tokio::time::sleep_until(deadline + waits.waited) => return,
            changed = person.changed() => {
                if changed.is_err() {
                    tokio::time::sleep_until(deadline + waits.waited).await;
                    return;
                }
            }
        }
    }
}

/// What answers the host calls an execution makes.
///
/// The kernel's identity is the handler's, set by whoever made it: nothing
/// a frame says about a session or an agent reaches it.
#[async_trait::async_trait]
pub trait HostCallHandler: Send {
    /// Answer one call. `stop` becomes `true` when the execution's time runs
    /// out, it is cancelled, its kernel is restarted, or its kernel's
    /// process ends while the call runs: the handler ends what it started, as
    /// a direct tool's call does, withdraws a question it waits on, and
    /// still answers, so what it did is recorded.
    async fn call(
        &mut self,
        service: &str,
        method: &str,
        arguments: serde_json::Value,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<serde_json::Value, HostCallError>;

    /// What asks waits for its person, or does no longer: a handler whose caller's time is
    /// counted counts none of it meanwhile.
    fn waits_for_its_person(&mut self, begins: bool) {
        let _ = begins;
    }

    /// The execution is under way, and `printing` is what it prints as it does, of both its streams as it comes: for a caller
    /// that tells it before the execution ends. By default nothing is told.
    fn prints(&mut self, printing: Printing) {
        drop(printing);
    }

    /// Keep a display the execution made, whole and within its bounds
    /// ([`super::display`]), as it arrives, and answer with where each
    /// representation is: its media type, size and artifact. A refusal says
    /// why, and the display is named in the execution's result as not kept;
    /// whatever the handler did keep of it, it undoes first, so no display
    /// is left half recorded.
    ///
    /// By default a handler keeps nothing: one with nowhere to record a
    /// display, a skill's runner's or a test's, refuses every one, failing
    /// closed.
    async fn display(
        &mut self,
        display: Display,
    ) -> Result<Vec<oath_core::kernel::DisplayRepresentation>, String> {
        let _ = display;
        Err("this host keeps no displays".to_owned())
    }

    /// The clock of this handler's waits for a person, whose time an
    /// execution does not count against its timeout. By default none: a handler
    /// that never waits for a person, a skill's runner's or a test's, is held
    /// to its timeout as it always was.
    fn person_waits(&self) -> Option<tokio::sync::watch::Receiver<PersonWaits>> {
        None
    }
}

/// A launched kernel and the channel to it.
#[derive(Debug)]
pub struct Kernel {
    process_id: ProcessId,
    pub(super) control: std::sync::Arc<ChannelControl>,
    pub(super) reader: tokio::sync::Mutex<FrameReader>,
    writer: tokio::sync::Mutex<FrameWriter>,
    hello: Hello,
    /// Raised once a person asks for the kernel to be restarted: the
    /// execution running, and any begun after, is interrupted as a
    /// cancellation's is, and says why.
    restart: tokio::sync::watch::Sender<bool>,
    /// Raised while an execution's host call is being answered, from before
    /// the handler is asked to the moment the code is told, and interrupted
    /// if it is to be: what a restart waits on before it counts its
    /// interrupt's grace, since the code hears an interrupt only once its
    /// call is answered ([`Self::host_call_answered_within`]).
    answering: tokio::sync::watch::Sender<bool>,
    /// What an earlier execution's thread wrote, dropped and not yet said.
    late: std::sync::Mutex<LateOutput>,
}

/// Lowers [`Kernel`]'s `answering` when dropped, however the answer ends.
struct Answering<'k>(&'k tokio::sync::watch::Sender<bool>);

impl Drop for Answering<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

impl Kernel {
    /// Wait for a launched kernel to announce itself, and check it speaks
    /// this host's protocol.
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::DidNotStart`] for a kernel that says nothing in
    /// time, ends first, or speaks another major version; the kernel is
    /// stopped.
    pub async fn connect(channelled: Channelled) -> Result<Self, KernelError> {
        let Channelled {
            process_id,
            stdin,
            stdout,
            control,
            // A kernel's holds nothing; a skill's runner's result and
            // failure are scrubbed by the skill manager, which holds the
            // same, and refuses a host call whose arguments carry what it
            // holds.
            scrubber: _,
            gateway: _,
        } = channelled;
        let mut reader = FrameReader::new(stdout);
        let first = tokio::time::timeout(HELLO_TIMEOUT, reader.read()).await;
        let hello = match first {
            Ok(Ok(FromKernel::Hello {
                protocol,
                runtime_version,
                package_fingerprint,
            })) => Hello {
                protocol,
                runtime_version,
                package_fingerprint,
            },
            Ok(Ok(other)) => {
                control.stop();
                return Err(KernelError::DidNotStart(format!(
                    "it spoke before announcing itself: {other:?}"
                )));
            }
            Ok(Err(error)) => {
                control.stop();
                let said = control.stderr_tail(2048);
                return Err(KernelError::DidNotStart(format!(
                    "{error}; it said: {said}"
                )));
            }
            Err(_) => {
                control.stop();
                return Err(KernelError::DidNotStart(
                    "it did not announce itself in time".to_owned(),
                ));
            }
        };
        if major(&hello.protocol) != major(PROTOCOL_VERSION) {
            control.stop();
            return Err(KernelError::DidNotStart(format!(
                "it speaks kernel protocol {}, and this host {PROTOCOL_VERSION}",
                hello.protocol
            )));
        }
        Ok(Self {
            process_id,
            control,
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(FrameWriter::new(stdin)),
            hello,
            restart: tokio::sync::watch::channel(false).0,
            answering: tokio::sync::watch::channel(false).0,
            late: std::sync::Mutex::new(LateOutput::default()),
        })
    }

    /// The process it runs as.
    #[must_use]
    pub const fn process_id(&self) -> ProcessId {
        self.process_id
    }

    /// What it announced.
    #[must_use]
    pub const fn hello(&self) -> &Hello {
        &self.hello
    }

    /// Whether its process has ended.
    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.control.ending().is_some()
    }

    /// Interrupt the execution running, if one is, because a person asked
    /// for the kernel to be restarted: `KeyboardInterrupt` in the code, then
    /// [`INTERRUPT_GRACE`] for it to finish, as a cancellation's interrupt; a host
    /// call it is making is told to stop. It stays raised: an execution begun after
    /// it is interrupted at once, since the kernel is being ended.
    pub fn interrupt_for_restart(&self) {
        self.restart.send_replace(true);
    }

    /// Wait up to `limit` until no host call of an execution is being
    /// answered, or the kernel has ended: whether that came in time.
    ///
    /// A host call told to stop is still awaited, so its operation is
    /// recorded whole, and the code is interrupted only once it is answered:
    /// a wait for a person or for a process answers at once, and a join once
    /// each child it runs has finished its turn. A person's restart waits for
    /// this before it counts the interrupt's grace, so an execution whose code
    /// would stop at once is not stopped unsaved while the host still holds it
    /// in a call. A call begun once the restart was asked for is not answered
    /// by the handler at all, so after [`Self::interrupt_for_restart`] nothing
    /// new raises this.
    pub async fn host_call_answered_within(&self, limit: Duration) -> bool {
        let mut answering = self.answering.subscribe();
        let answered = async {
            let _ = answering.wait_for(|answering| !*answering).await;
        };
        tokio::select! {
            () = answered => true,
            _ = self.control.ended() => true,
            () = tokio::time::sleep(limit) => false,
        }
    }

    pub(super) async fn send(&self, frame: &ToKernel) -> Result<(), KernelError> {
        Ok(self.writer.lock().await.write(frame).await?)
    }

    /// Drop output a frame carries that names an execution other than
    /// `running`, the one being read for, if any: an earlier execution's
    /// thread's, counted as late; output naming no execution was written
    /// between executions and is dropped uncounted.
    fn drop_late(&self, frame: &FromKernel, running: Option<&str>) {
        let (stream, made_in, text) = match frame {
            FromKernel::Stdout { execution_id, text } => (0, execution_id, text),
            FromKernel::Stderr { execution_id, text } => (1, execution_id, text),
            _ => return,
        };
        if let Some(made_in) = made_in
            && Some(made_in.as_str()) != running
        {
            self.late
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .dropped(stream, text);
        }
    }

    /// The lines of late output dropped since the last execution said them.
    fn take_late(&self) -> Option<u64> {
        self.late
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Run `code`, answering its host calls through `handler`, interrupting
    /// it past `timeout`, when `cancel` is raised, or when a person asks for
    /// the kernel to be restarted ([`Self::interrupt_for_restart`]).
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::Unresponsive`] for a kernel that did not finish
    /// an interrupted execution in time, and [`KernelError::Channel`] for one
    /// whose channel failed, which means it ended.
    pub async fn execute(
        &self,
        execution_id: &str,
        code: &str,
        timeout: Duration,
        mut cancel: Option<tokio::sync::watch::Receiver<bool>>,
        handler: &mut dyn HostCallHandler,
    ) -> Result<Execution, KernelError> {
        self.send(&ToKernel::Execute {
            execution_id: execution_id.to_owned(),
            code: code.to_owned(),
        })
        .await?;
        let mut reader = self.reader.lock().await;
        let mut execution = Execution {
            status: String::new(),
            interrupted: None,
            stdout: String::new(),
            stdout_total: 0,
            stderr: String::new(),
            stderr_total: 0,
            result: None,
            error: None,
            catalog: Catalog::default(),
            host_calls: 0,
            displays: Displays::default(),
            failed_calls: Vec::new(),
            failed_calls_unnamed: 0,
            late_output_dropped: None,
        };
        let recent = Recent::default();
        handler.prints(recent.printing());
        // This execution's displays, put together as their frames arrive
        // and each kept as it is whole.
        let mut assembly = Assembly::new(execution_id);
        let deadline = tokio::time::Instant::now() + timeout;
        // The handler's waits for a person, which move the deadline.
        let mut person = handler.person_waits();
        let mut grace_until: Option<tokio::time::Instant> = None;
        let mut restart = self.restart.subscribe();
        loop {
            let cancelled = async {
                match cancel.as_mut() {
                    Some(cancel) if grace_until.is_none() => {
                        if cancel.wait_for(|raised| *raised).await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                    _ => std::future::pending::<()>().await,
                }
            };
            let restarting = async {
                if grace_until.is_some() || restart.wait_for(|raised| *raised).await.is_err() {
                    std::future::pending::<()>().await;
                }
            };
            let limit = async {
                match grace_until {
                    Some(grace) => tokio::time::sleep_until(grace).await,
                    None => time_runs_out(deadline, &mut person).await,
                }
            };
            let frame = tokio::select! {
                frame = reader.read() => frame?,
                () = limit => {
                    if grace_until.is_some() {
                        // What it had received is kept, said to be partial
                        // where it is told.
                        execution.status = "unresponsive".to_owned();
                        execution.displays = assembly.finish(0);
                        execution.late_output_dropped = self.take_late();
                        return Err(KernelError::Unresponsive {
                            partial: Some(Box::new(execution)),
                        });
                    }
                    execution.interrupted = Some(Interrupted::Timeout);
                    grace_until = Some(tokio::time::Instant::now() + INTERRUPT_GRACE);
                    self.send(&ToKernel::Interrupt { execution_id: execution_id.to_owned() }).await?;
                    continue;
                }
                () = cancelled => {
                    execution.interrupted = Some(Interrupted::Cancelled);
                    grace_until = Some(tokio::time::Instant::now() + INTERRUPT_GRACE);
                    self.send(&ToKernel::Interrupt { execution_id: execution_id.to_owned() }).await?;
                    continue;
                }
                () = restarting => {
                    execution.interrupted = Some(Interrupted::Restarted);
                    grace_until = Some(tokio::time::Instant::now() + INTERRUPT_GRACE);
                    self.send(&ToKernel::Interrupt { execution_id: execution_id.to_owned() }).await?;
                    continue;
                }
            };
            let ours = |id: &Option<String>| id.as_deref() == Some(execution_id);
            match frame {
                FromKernel::ExecutionStarted { .. } => {}
                // Output is this execution's only when the kernel says so:
                // what a background thread or subprocess wrote between
                // executions belongs to none of them.
                FromKernel::Stdout {
                    execution_id: id,
                    text,
                } if ours(&id) => {
                    recent.came(&text);
                    keep(&mut execution.stdout, &mut execution.stdout_total, &text);
                }
                FromKernel::Stderr {
                    execution_id: id,
                    text,
                } if ours(&id) => {
                    recent.came(&text);
                    keep(&mut execution.stderr, &mut execution.stderr_total, &text);
                }
                // An earlier execution's thread's, dropped and counted;
                // what names none, dropped.
                FromKernel::Stdout { .. } | FromKernel::Stderr { .. } => {
                    self.drop_late(&frame, Some(execution_id));
                }
                FromKernel::ExecutionResult {
                    execution_id: id,
                    repr,
                } if id == execution_id => execution.result = Some(repr),
                FromKernel::ExecutionError {
                    execution_id: id,
                    name,
                    message,
                    traceback,
                } if id == execution_id => execution.error = Some((name, message, traceback)),
                FromKernel::ExecutionCompleted {
                    execution_id: done,
                    status,
                    catalog,
                    displays_dropped,
                } if done == execution_id => {
                    execution.status = status;
                    execution.catalog = catalog;
                    execution.displays = assembly.finish(displays_dropped);
                    execution.late_output_dropped = self.take_late();
                    return Ok(execution);
                }
                // An earlier execution's, late.
                FromKernel::ExecutionResult { .. }
                | FromKernel::ExecutionError { .. }
                | FromKernel::ExecutionCompleted { .. } => {}
                FromKernel::HostCall {
                    call_id,
                    execution_id: made_in,
                    service,
                    method,
                    arguments,
                } => {
                    // Raised before a restart is looked for, so a restart
                    // asked for meanwhile either finds this call answering
                    // and waits for it, or is seen here and the call is not
                    // made (`Self::host_call_answered_within`).
                    self.answering.send_replace(true);
                    let answering = Answering(&self.answering);
                    let answer = if !ours(&made_in) {
                        // Made outside this execution (a thread an earlier
                        // one left running): not attributed to this one, and
                        // not done.
                        Err(HostCallError {
                            kind: "failed".to_owned(),
                            message: "a host call is answered only while the execution that makes it runs".to_owned(),
                        })
                    } else if grace_until.is_some() || *restart.borrow() {
                        // Interrupted, or about to be for a person's
                        // restart: nothing more is done on its behalf.
                        Err(HostCallError {
                            kind: "failed".to_owned(),
                            message: "the execution was interrupted".to_owned(),
                        })
                    } else {
                        execution.host_calls += 1;
                        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                        let call = handler.call(&service, &method, arguments, stop_rx);
                        tokio::pin!(call);
                        // The call runs inside the execution's time: past it,
                        // on a cancellation, or on a person's restart, it is
                        // told to stop, and still awaited, so its operation is
                        // recorded whole. Time it spends waiting for a person
                        // is not counted. And when the kernel's process ends
                        // while the call runs, nothing more is done for an
                        // execution no one will hear from: the call is told to
                        // stop, a question it waits on withdrawn, and the
                        // execution ends lost, its outcome unknown.
                        let mut lost = false;
                        let answer = loop {
                            let cancelled = async {
                                match cancel.as_mut() {
                                    Some(cancel) if !*stop_tx.borrow() => {
                                        if cancel.wait_for(|raised| *raised).await.is_err() {
                                            std::future::pending::<()>().await;
                                        }
                                    }
                                    _ => std::future::pending::<()>().await,
                                }
                            };
                            let stopping = *stop_tx.borrow();
                            let restarting = async {
                                if restart.wait_for(|raised| *raised).await.is_err() {
                                    std::future::pending::<()>().await;
                                }
                            };
                            let ended = async {
                                if lost {
                                    std::future::pending::<()>().await;
                                }
                                let _ = self.control.ended().await;
                            };
                            tokio::select! {
                                answer = &mut call => break answer,
                                () = time_runs_out(deadline, &mut person), if !stopping => {
                                    execution.interrupted = Some(Interrupted::Timeout);
                                    let _ = stop_tx.send(true);
                                }
                                () = ended, if !lost => {
                                    lost = true;
                                    let _ = stop_tx.send(true);
                                }
                                () = cancelled, if !stopping => {
                                    execution.interrupted = Some(Interrupted::Cancelled);
                                    let _ = stop_tx.send(true);
                                }
                                () = restarting, if !stopping => {
                                    execution.interrupted = Some(Interrupted::Restarted);
                                    let _ = stop_tx.send(true);
                                }
                            }
                        };
                        // Its kernel is gone: no one reads the answer, and
                        // the execution's outcome is lost with it.
                        if lost {
                            return Err(KernelError::Channel(ChannelError::Closed));
                        }
                        // Named in its result, so a refusal the code caught
                        // is not read as success.
                        if let Err(error) = &answer {
                            execution.call_failed(&service, &method, error);
                        }
                        answer
                    };
                    self.reply(call_id, answer).await?;
                    // Time ran out, or the turn or the kernel was ended, while
                    // the call ran: interrupt the code.
                    if execution.interrupted.is_some() && grace_until.is_none() {
                        grace_until = Some(tokio::time::Instant::now() + INTERRUPT_GRACE);
                        self.send(&ToKernel::Interrupt {
                            execution_id: execution_id.to_owned(),
                        })
                        .await?;
                    }
                    drop(answering);
                }
                // Protocol 1.1's display frames: put together per display and
                // media type, bounded and checked, and each display handed to
                // the handler to keep once it is whole. One naming another
                // execution is refused there.
                FromKernel::DisplayChunk {
                    execution_id: id,
                    index,
                    media_type,
                    data,
                } => assembly.chunk(&id, index, &media_type, &data),
                FromKernel::DisplayData {
                    execution_id: id,
                    index,
                    representations,
                    dropped,
                } => {
                    if let Some(display) = assembly.data(&id, index, &representations, &dropped) {
                        keep_display(&mut assembly, handler, display).await;
                    }
                }
                FromKernel::ProtocolError { detail } => {
                    return Err(KernelError::Protocol(detail));
                }
                other => {
                    return Err(KernelError::Protocol(format!(
                        "unexpected during an execution: {other:?}"
                    )));
                }
            }
        }
    }

    /// Answer a host call. A result too large for one frame is not sent: the
    /// call fails instead, saying why, and the channel stays whole.
    pub(super) async fn reply(
        &self,
        call_id: String,
        answer: Result<serde_json::Value, HostCallError>,
    ) -> Result<(), KernelError> {
        let reply = match answer {
            Ok(result) => ToKernel::HostCallResult {
                call_id: call_id.clone(),
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => ToKernel::HostCallResult {
                call_id: call_id.clone(),
                ok: false,
                result: None,
                error: Some(error),
            },
        };
        match self.send(&reply).await {
            Err(KernelError::Channel(ChannelError::TooLarge)) => {
                self.send(&ToKernel::HostCallResult {
                    call_id,
                    ok: false,
                    result: None,
                    error: Some(HostCallError {
                        kind: "failed".to_owned(),
                        message: "the result is larger than the channel carries; ask for less \
                                  (a line range, a narrower search)"
                            .to_owned(),
                    }),
                })
                .await
            }
            other => other,
        }
    }

    /// Save the durable namespace, at most `max_bytes` of it.
    ///
    /// Bounded in time ([`SAVE_TIMEOUT`]) and in what it reads: the kernel
    /// runs the user's code, which can replace the code that saves.
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::Unresponsive`] for a kernel that does not finish
    /// in time, [`KernelError::Protocol`] for one that sends more than it was
    /// asked for or something else, and [`KernelError::Channel`]. After any of
    /// them the channel cannot be trusted to be at a frame's start: the
    /// caller ends the kernel.
    pub async fn snapshot(&self, max_bytes: u64) -> Result<Saved, KernelError> {
        self.snapshot_within(max_bytes, SAVE_TIMEOUT).await
    }

    /// As [`Self::snapshot`], within `limit` rather than [`SAVE_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// As [`Self::snapshot`].
    pub async fn snapshot_within(
        &self,
        max_bytes: u64,
        limit: Duration,
    ) -> Result<Saved, KernelError> {
        tokio::time::timeout(limit, self.snapshot_unbounded(max_bytes))
            .await
            .map_err(|_| KernelError::Unresponsive { partial: None })?
    }

    async fn snapshot_unbounded(&self, max_bytes: u64) -> Result<Saved, KernelError> {
        let request_id = format!("snapshot_{}", uuid_like());
        self.send(&ToKernel::Snapshot {
            request_id: request_id.clone(),
            max_bytes,
        })
        .await?;
        let mut reader = self.reader.lock().await;
        let mut document = String::new();
        loop {
            let frame = reader.read().await?;
            match frame {
                FromKernel::SnapshotChunk {
                    request_id: r,
                    data,
                } if r == request_id => {
                    if (document.len() + data.len()) as u64 > max_bytes + DOCUMENT_SLACK_BYTES {
                        return Err(KernelError::Protocol(format!(
                            "the saved namespace exceeds the {max_bytes} bytes asked for"
                        )));
                    }
                    document.push_str(&data);
                }
                FromKernel::SnapshotResult {
                    request_id: r,
                    variables,
                    skipped,
                    unlisted,
                } if r == request_id => {
                    return Ok(Saved {
                        document,
                        variables,
                        skipped,
                        unlisted,
                    });
                }
                // An earlier execution's thread's, counted as late; what a
                // background subprocess wrote between executions.
                FromKernel::Stdout { .. } | FromKernel::Stderr { .. } => {
                    self.drop_late(&frame, None);
                }
                // What an execution sent late.
                FromKernel::ExecutionStarted { .. }
                | FromKernel::ExecutionResult { .. }
                | FromKernel::ExecutionError { .. }
                | FromKernel::ExecutionCompleted { .. }
                | FromKernel::DisplayChunk { .. }
                | FromKernel::DisplayData { .. } => {}
                // A thread an execution left running: no execution is
                // running, so nothing is done for it.
                FromKernel::HostCall { call_id, .. } => {
                    self.reply(
                        call_id,
                        Err(HostCallError {
                            kind: "failed".to_owned(),
                            message: "a host call is answered only while the execution that makes it runs".to_owned(),
                        }),
                    )
                    .await?;
                }
                other => {
                    return Err(KernelError::Protocol(format!(
                        "unexpected during a snapshot: {other:?}"
                    )));
                }
            }
        }
    }

    /// Restore `document`, dropping every variable that holds a handle not
    /// among `valid_handles`. Bounded in time, as [`Self::snapshot`] is.
    ///
    /// # Errors
    ///
    /// A document the kernel cannot read is not an error: it is
    /// [`Restored::failure`], and the kernel's namespace is as it was. Returns
    /// [`KernelError::Unresponsive`] when it does not answer in time,
    /// [`KernelError::Protocol`] when it answers with something else, and
    /// [`KernelError::Channel`]; after any of them the caller ends the kernel.
    pub async fn restore(
        &self,
        document: &str,
        valid_handles: Vec<(String, String)>,
    ) -> Result<Restored, KernelError> {
        tokio::time::timeout(
            SAVE_TIMEOUT,
            self.restore_unbounded(document, valid_handles),
        )
        .await
        .map_err(|_| KernelError::Unresponsive { partial: None })?
    }

    async fn restore_unbounded(
        &self,
        document: &str,
        valid_handles: Vec<(String, String)>,
    ) -> Result<Restored, KernelError> {
        let request_id = format!("restore_{}", uuid_like());
        let mut start = 0;
        while start < document.len() {
            let mut end = (start + RESTORE_CHUNK_BYTES).min(document.len());
            while !document.is_char_boundary(end) {
                end -= 1;
            }
            self.send(&ToKernel::RestoreChunk {
                request_id: request_id.clone(),
                data: document[start..end].to_owned(),
            })
            .await?;
            start = end;
        }
        self.send(&ToKernel::Restore {
            request_id: request_id.clone(),
            valid_handles,
        })
        .await?;
        let mut reader = self.reader.lock().await;
        loop {
            let frame = reader.read().await?;
            match frame {
                FromKernel::RestoreResult {
                    request_id: r,
                    restored,
                    dropped,
                    error,
                } if r == request_id => {
                    return Ok(Restored {
                        restored,
                        dropped,
                        failure: error,
                    });
                }
                // An earlier execution's thread's, counted as late.
                FromKernel::Stdout { .. } | FromKernel::Stderr { .. } => {
                    self.drop_late(&frame, None);
                }
                other => {
                    return Err(KernelError::Protocol(format!(
                        "unexpected during a restore: {other:?}"
                    )));
                }
            }
        }
    }

    /// Ask it to end, and end it if it has not within `grace`.
    pub async fn shutdown(&self, grace: Duration) {
        let _ = self.send(&ToKernel::Shutdown).await;
        if tokio::time::timeout(grace, self.control.ended())
            .await
            .is_err()
        {
            self.stop().await;
        }
    }

    /// End it, the whole sandbox, now, and wait for that to be recorded.
    pub async fn stop(&self) {
        self.control.stop();
        let _ = self.control.ended().await;
    }
}

/// Hand a whole display to `handler` to keep, and say in the execution's
/// displays where it went, or why it was not kept.
async fn keep_display(
    assembly: &mut Assembly,
    handler: &mut dyn HostCallHandler,
    display: Display,
) {
    let index = display.index;
    let text = display.text().map(|text| {
        match text
            .char_indices()
            .nth(oath_core::event::KernelDisplayProduced::TEXT_CHARS)
        {
            Some((end, _)) => format!("{}…", &text[..end]),
            None => text,
        }
    });
    match handler.display(display).await {
        Ok(representations) => assembly.kept(Kept {
            index,
            representations,
            text,
        }),
        Err(why) => assembly.not_kept(index, format!("it could not be kept: {why}")),
    }
}

/// Keep `text` in `kept` up to the bound, counting it all.
/// The newest of what a running execution printed, of both its streams as it came.
#[derive(Debug, Default, Clone)]
struct Recent(std::sync::Arc<std::sync::Mutex<Newest>>);

#[derive(Debug, Default)]
struct Newest {
    kept: std::collections::VecDeque<u8>,
    /// More came than is kept.
    cut: bool,
}

impl Recent {
    fn came(&self, text: &str) {
        let mut newest = (self.0.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let from = text.len().saturating_sub(NEWEST_BYTES);
        newest.kept.extend(&text.as_bytes()[from..]);
        let over = newest.kept.len().saturating_sub(NEWEST_BYTES);
        newest.kept.drain(..over);
        newest.cut |= from > 0 || over > 0;
    }

    fn printing(&self) -> Printing {
        let recent = self.clone();
        Printing::new(move |bytes| {
            let newest = (recent.0.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
            let from = newest.kept.len().saturating_sub(bytes);
            let tail: Vec<u8> = newest.kept.iter().skip(from).copied().collect();
            let cut = newest.cut || from > 0;
            String::from_utf8_lossy(from_a_line(&tail, cut)).into_owned()
        })
    }
}

fn keep(kept: &mut String, total: &mut u64, text: &str) {
    *total += text.len() as u64;
    let room = MAX_EXECUTION_OUTPUT_BYTES.saturating_sub(kept.len());
    if room == 0 {
        return;
    }
    let mut end = text.len().min(room);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    kept.push_str(&text[..end]);
}

fn major(version: &str) -> &str {
    version.split('.').next().unwrap_or(version)
}

/// A request id unique within the process.
fn uuid_like() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The newest of both streams is kept as it came, within its bound, and given from the start of a line.
    #[test]
    fn the_newest_an_execution_printed_is_kept_within_its_bound() {
        let recent = Recent::default();
        let printing = recent.printing();
        assert_eq!(printing.latest(100), "");
        recent.came("out\n");
        recent.came("err\n");
        assert_eq!(printing.latest(100), "out\nerr\n");
        assert_eq!(printing.latest(6), "err\n");
        for line in 0..10_000 {
            recent.came(&format!("line {line}\n"));
        }
        let all = printing.latest(usize::MAX);
        assert!(all.len() <= NEWEST_BYTES && all.starts_with("line "));
        assert!(all.ends_with("line 9999\n"));
        recent.came(&"\u{e9}".repeat(NEWEST_BYTES));
        assert!(printing.latest(usize::MAX).ends_with('\u{e9}'));
    }
}
