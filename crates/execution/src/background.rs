//! Long-running processes.
//!
//! `process.start` launches a command the supervisor keeps rather than waits
//! for. It is registered exactly as an `exec` is, `ATTACHED`, with its sandbox,
//! before it runs; then the supervisor holds it here: its output in bounded
//! buffers a caller reads from a cursor, its standard input, and the means to
//! signal and stop it. It ends when it exits, when it is stopped, or when its
//! host stops, and `process.ended` records which.
//!
//! A host that stopped without ending its processes left them `RUNNING` in the
//! store with nobody supervising them; the next host records them `LOST`
//! ([`recover_processes`]).
//!
//! Only the agent that started a process may act on it, and the person whose
//! session it is, whose host judges that (`HeldProcesses::of_person`). Another
//! agent's is not found, rather than refused, so its existence is not disclosed.
//!
//! Each end is told, once its `process.ended` has committed, to whoever
//! listens ([`ProcessEnding`]): how the runtime learns that a turn waiting on
//! the process may go on. The store holds the end whether or not anything
//! listens.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::artifact::ArtifactKind;
use oath_core::event::{
    DomainEvent, NewEvent, ProcessEnded, ProtectedPathAttempt, ProtectedPathFound, StreamRef,
};
use oath_core::ids::{AgentId, ArtifactId, ProcessId, SessionId};
use oath_core::process::ProcessStatus;
use oath_core::time::Clock;
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::process::{self as process_repo, ProcessEnd};
use oath_store::{Database, DeferredCause, EventWriter, StateMutation, StoreResult};
use tokio::io::AsyncWriteExt as _;

use crate::capability::CapabilityContext;
use crate::protected::{ProtectedWatch, Walked};
use crate::sandbox::{ProcessSignal, SandboxBackend, SandboxedChild};
use crate::scrub::Scrubber;

mod seen;

use seen::{Both, By, Stopping};
pub use seen::{KEPT_BYTES, Look};

/// How many processes one agent, or one program's task, may have running at
/// once.
///
/// **Provisional**. A dev server and a watcher fit with room to spare, and a
/// loop that starts processes stops early rather than filling the host. Each
/// has its own, so a worker is never told to stop what another started.
pub const MAX_RUNNING: usize = 8;

/// Whose a process is: the agent that started it and the folder it works on.
///
/// Both, since a task given to an agent program acts in the name of the agent
/// that delegated it, in a view of its own: neither reaches what the other
/// started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Starter {
    /// The agent.
    pub agent_id: AgentId,
    /// The folder: a session's, or the view of one that a child or a program
    /// works in.
    pub workspace_id: oath_core::ids::WorkspaceId,
}

impl From<&CapabilityContext> for Starter {
    fn from(context: &CapabilityContext) -> Self {
        Self {
            agent_id: context.agent_id,
            workspace_id: context.workspace_id,
        }
    }
}

/// The most of each stream kept, the latest bytes.
///
/// **Provisional.** A long-running process is read for what it is saying now,
/// so the buffer keeps the end rather than the beginning, and its whole
/// stream's artifact is these bytes. A mebibyte per stream bounds eight
/// processes to sixteen.
pub const RETAINED_OUTPUT_BYTES: usize = 1024 * 1024;

/// The most one read returns of each stream.
///
/// **Provisional.** Enough for a screen of a server's log; a caller that wants
/// more reads again from where it got to.
pub const MAX_READ_BYTES: usize = 64 * 1024;

/// How many ended processes a host keeps the output of, for a read after the
/// end. **Provisional**; an older one's output is in its artifacts.
const KEPT_ENDED: usize = 64;

/// How long what is written to a process's standard input may take to be taken in.
///
/// **Provisional**: one that reads its input at all has read a line of it long before, and one
/// that reads none of it would hold whoever writes for as long as it runs.
pub const TAKEN_IN_WITHIN: Duration = Duration::from_secs(10);

/// One stream's retained bytes, and where they sit in the whole stream.
#[derive(Debug)]
struct Stream {
    /// The most kept.
    most: usize,
    retained: VecDeque<u8>,
    /// The offset in the whole stream of `retained[0]`.
    start: u64,
    /// Every byte the stream has produced.
    total: u64,
}

impl Default for Stream {
    fn default() -> Self {
        Self::of(RETAINED_OUTPUT_BYTES)
    }
}

impl Stream {
    /// One that keeps the latest `most` bytes.
    fn of(most: usize) -> Self {
        Self {
            most,
            retained: VecDeque::new(),
            start: 0,
            total: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        self.retained.extend(bytes);
        self.let_go();
    }

    /// Keep the latest `most` bytes from now on.
    fn keep_only(&mut self, most: usize) {
        self.most = most;
        self.let_go();
        self.retained.shrink_to_fit();
    }

    fn let_go(&mut self) {
        let excess = self.retained.len().saturating_sub(self.most);
        if excess > 0 {
            self.retained.drain(..excess);
            self.start += excess as u64;
        }
    }

    /// From `from` on, at most `limit` bytes, of whole characters alone: what begins part way
    /// through one begins after it, and one whose end has not come is left for the next look,
    /// but where none will, the stream being `over`.
    fn whole_characters(&self, from: u64, limit: usize, over: bool) -> Look {
        let skipped = self.start.saturating_sub(from);
        let from = from.clamp(self.start, self.total);
        let offset = usize::try_from(from - self.start).unwrap_or(usize::MAX);
        // Room for one character at the least, or a look could go on from where it began for ever.
        let limit = limit.max(4);
        let mut bytes: Vec<u8> = (self.retained.iter().skip(offset).take(limit).copied()).collect();
        // No character is longer than four bytes, and each byte of one but its first says so.
        let goes_on = |byte: &u8| byte & 0b1100_0000 == 0b1000_0000;
        let amid = bytes
            .iter()
            .take(3)
            .take_while(|byte| goes_on(byte))
            .count();
        bytes.drain(..amid);
        let is_the_end = over && from + (amid + bytes.len()) as u64 == self.total;
        let unfinished = (1..=bytes.len().min(3)).find(|back| {
            let (first, rest) = bytes[bytes.len() - back..]
                .split_first()
                .expect("one or more");
            let long = match first {
                0b1100_0000..=0b1101_1111 => 2,
                0b1110_0000..=0b1110_1111 => 3,
                0b1111_0000..=0b1111_0111 => 4,
                _ => 1,
            };
            long > *back && rest.iter().all(goes_on)
        });
        if let Some(back) = unfinished.filter(|_| !is_the_end) {
            bytes.truncate(bytes.len() - back);
        }
        Look {
            from: from + amid as u64,
            to: from + (amid + bytes.len()) as u64,
            text: String::from_utf8_lossy(&bytes).into_owned(),
            skipped: skipped + if skipped > 0 { amid as u64 } else { 0 },
            total: self.total,
        }
    }

    fn read(&self, from: u64, limit: usize) -> StreamRead {
        let skipped = self.start.saturating_sub(from);
        let from = from.clamp(self.start, self.total);
        let offset = usize::try_from(from - self.start).unwrap_or(usize::MAX);
        let bytes: Vec<u8> = self
            .retained
            .iter()
            .skip(offset)
            .take(limit)
            .copied()
            .collect();
        StreamRead {
            from,
            to: from + bytes.len() as u64,
            text: String::from_utf8_lossy(&bytes).into_owned(),
            skipped,
            total: self.total,
        }
    }
}

/// What a read of one stream returned.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StreamRead {
    /// Where the bytes returned start, in the whole stream.
    pub from: u64,
    /// Where they end: the cursor to read from next.
    pub to: u64,
    /// The bytes, as text.
    pub text: String,
    /// Bytes before `from` the caller asked for that are no longer kept.
    pub skipped: u64,
    /// Every byte the stream has produced so far.
    pub total: u64,
}

/// How a process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ending {
    /// Its terminal status.
    pub status: ProcessStatus,
    /// Its exit code, when it exited on its own.
    pub exit_code: Option<i32>,
    /// Its retained standard output, stored.
    pub stdout_artifact_id: Option<ArtifactId>,
    /// Its retained standard error, stored.
    pub stderr_artifact_id: Option<ArtifactId>,
    /// The limit its sandbox reached, as its end records it.
    pub limit_reached: Option<oath_core::process::LimitReached>,
    /// Whether its session's person stopped it.
    pub by_person: bool,
}

/// Where a held process is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The process.
    pub process_id: ProcessId,
    /// What it runs.
    pub program: String,
    /// Its status.
    pub status: ProcessStatus,
    /// Its exit code, when it exited on its own.
    pub exit_code: Option<i32>,
    /// The limit its sandbox reached, once it has ended, as its end records
    /// it: `MEMORY` when the kernel ended the whole sandbox at its memory
    /// bound, `TASKS` when a process it started was refused at its task bound,
    /// so an agent does not take an ending at a bound for one of its own
    /// making, as `exec`'s `limit_reached` says.
    pub limit_reached: Option<oath_core::process::LimitReached>,
    /// Why its covers ended it, where they did, as `exec`'s summary says.
    pub uncovered: Option<String>,
    /// Whether its session's person stopped it, which is no fault of its.
    pub by_person: bool,
    /// Bytes of standard output produced so far.
    pub stdout_total: u64,
    /// Bytes of standard error produced so far.
    pub stderr_total: u64,
    /// Its output's artifacts, once it has ended.
    pub artifacts: Vec<ArtifactId>,
    /// The protected paths it created that the host set aside, found at a
    /// root turn's end while it ran or at its own end: where the agent is told
    /// of them.
    pub protected_paths: Vec<ProtectedPathFound>,
}

/// One held process.
#[derive(Debug)]
struct Held {
    owner: Starter,
    session: SessionId,
    program: String,
    launcher_pid: Option<u32>,
    stdout: Arc<Mutex<Stream>>,
    stderr: Arc<Mutex<Stream>>,
    both: Arc<Both>,
    /// A secret its person typed, for each of its streams' scrubbers.
    learns: [tokio::sync::mpsc::UnboundedSender<Secret>; 2],
    stopping: Stopping,
    stdin: tokio::sync::Mutex<Option<tokio::process::ChildStdin>>,
    stop: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    ended: tokio::sync::watch::Receiver<Option<Ending>>,
    protected_paths: Mutex<Vec<ProtectedPathFound>>,
    uncovered: std::sync::OnceLock<String>,
}

impl Held {
    fn ending(&self) -> Option<Ending> {
        *self.ended.borrow()
    }

    fn report(&self, process_id: ProcessId) -> Report {
        let ending = self.ending();
        Report {
            process_id,
            program: self.program.clone(),
            status: ending.map_or(ProcessStatus::Running, |e| e.status),
            exit_code: ending.and_then(|e| e.exit_code),
            limit_reached: ending.and_then(|e| e.limit_reached),
            by_person: ending.is_some_and(|e| e.by_person),
            stdout_total: lock(&self.stdout).total,
            stderr_total: lock(&self.stderr).total,
            artifacts: ending
                .map(|e| {
                    e.stdout_artifact_id
                        .into_iter()
                        .chain(e.stderr_artifact_id)
                        .collect()
                })
                .unwrap_or_default(),
            protected_paths: lock(&self.protected_paths).clone(),
            uncovered: self.uncovered.get().cloned(),
        }
    }
}

/// Why a request about a held process could not be answered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeldError {
    /// No process of this agent's by that identity.
    #[error("no process {0} started by this agent")]
    NotFound(ProcessId),
    /// It has ended, so it cannot be written to or signalled.
    #[error("process {0} has ended")]
    Ended(ProcessId),
    /// It already has as many running as it may.
    #[error("{MAX_RUNNING} of your processes are already running; stop one first")]
    TooMany,
    /// Writing to its standard input failed, or it has none any more.
    #[error("process {process_id}'s standard input is closed")]
    StdinClosed {
        /// Which process.
        process_id: ProcessId,
    },
    /// It does not read what it is sent.
    #[error(
        "process {process_id} is not reading its standard input: it took in {taken} of {} bytes \
         in {} seconds", .given, TAKEN_IN_WITHIN.as_secs()
    )]
    NotReading {
        /// Which process.
        process_id: ProcessId,
        /// How much of what was written went in.
        taken: usize,
        /// How much there was.
        given: usize,
    },
    /// A signal could not be delivered.
    #[error("the signal could not be delivered: {0}")]
    Signal(String),
}

/// How many endings a listener that has fallen behind may miss before it
/// is told it lagged.
///
/// **Provisional.** Eight sessions' worth of running processes; a listener
/// told it lagged checks every waiting turn rather than the ones it missed,
/// so a small bound loses nothing.
const ENDINGS_HEARD: usize = 64;

/// A held process's end, told once its `process.ended` has committed, so a
/// listener reading the store finds it there: what wakes a turn that waits on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessEnding {
    /// The process.
    pub process_id: ProcessId,
    /// The session whose agent started it.
    pub session_id: SessionId,
    /// The agent that started it.
    pub agent_id: AgentId,
    /// How it ended.
    pub status: ProcessStatus,
}

/// The processes a supervisor holds.
#[derive(Debug)]
pub(crate) struct HeldProcesses {
    held: Mutex<HashMap<ProcessId, Arc<Held>>>,
    /// Ended processes, oldest first, so the oldest can be let go.
    ended_order: Mutex<VecDeque<ProcessId>>,
    /// Told of each end after it is recorded. Nothing listening is not an
    /// error: an end is in the store either way, and a host that starts reads
    /// it there.
    endings: tokio::sync::broadcast::Sender<ProcessEnding>,
}

impl Default for HeldProcesses {
    fn default() -> Self {
        Self {
            held: Mutex::default(),
            ended_order: Mutex::default(),
            endings: tokio::sync::broadcast::Sender::new(ENDINGS_HEARD),
        }
    }
}

/// What `command` runs, as a person would type it, shortened: how a process is named to one.
#[must_use]
pub fn as_typed(command: &oath_core::process::CommandLine) -> String {
    crate::sandbox::covers::told::command(command)
}

/// A secret a person typed, gone from memory once its scrubbers have it.
type Secret = zeroize::Zeroizing<Vec<u8>>;

/// Whose a supervised process is, for the record of its end: an agent's,
/// under a capability context, or a runtime plugin's run's, on its plugin's
/// stream.
#[derive(Debug, Clone, Copy)]
pub enum ProcessOwner {
    /// An agent's, on a task, against a workspace.
    Agent(CapabilityContext),
    /// A plugin's run.
    Plugin {
        /// The run.
        instance_id: oath_core::ids::PluginInstanceId,
        /// Its plugin.
        extension_id: oath_core::ids::ExtensionId,
    },
}

/// What [`HeldProcesses::adopt`] needs to keep and record a process.
pub(crate) struct Adoption {
    pub process_id: ProcessId,
    pub owner: ProcessOwner,
    pub program: String,
    pub child: SandboxedChild,
    pub backend: Arc<dyn SandboxBackend>,
    pub writer: Arc<EventWriter>,
    pub clock: Arc<dyn Clock>,
    pub artifacts: Arc<dyn ArtifactStore>,
    /// Its writable workspace's protected paths, walked again at its end.
    pub protected: Option<Arc<ProtectedWatch>>,
    /// What its output is scrubbed of before it is kept: its secrets'
    /// values; [`Scrubber::none`] for a process holding none.
    pub scrubber: Scrubber,
    /// Its egress gateway, for a process granted network, ended with it
    /// and recorded before its end.
    pub egress: Option<crate::egress::EgressGateway>,
}

impl HeldProcesses {
    /// Hear of each held process's end from now on, once it is recorded.
    pub(crate) fn endings(&self) -> tokio::sync::broadcast::Receiver<ProcessEnding> {
        self.endings.subscribe()
    }

    /// The processes `owner` started that this host holds and that still
    /// run, each with its session.
    pub(crate) fn running_of(&self, owner: Starter) -> Vec<(ProcessId, SessionId)> {
        let mut running: Vec<(ProcessId, SessionId)> = lock(&self.held)
            .iter()
            .filter(|(_, h)| h.owner == owner && h.ending().is_none())
            .map(|(process_id, h)| (*process_id, h.session))
            .collect();
        running.sort_unstable();
        running
    }

    /// How many processes `owner` started are running.
    pub(crate) fn running(&self, owner: Starter) -> usize {
        lock(&self.held)
            .values()
            .filter(|h| h.owner == owner && h.ending().is_none())
            .count()
    }

    /// Keep a launched process, and record its end when it comes.
    pub(crate) fn adopt(self: &Arc<Self>, adoption: Adoption) {
        let Adoption {
            process_id,
            owner,
            program,
            mut child,
            backend,
            writer,
            clock,
            artifacts,
            protected,
            scrubber,
            egress,
        } = adoption;
        // A held process is an agent's: a plugin's is channelled, never held.
        let ProcessOwner::Agent(context) = owner else {
            unreachable!("a plugin's process is channelled, never held for an agent")
        };
        let stdout = Arc::new(Mutex::new(Stream::default()));
        let stderr = Arc::new(Mutex::new(Stream::default()));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (ended_tx, ended_rx) = tokio::sync::watch::channel(None);
        let both = Arc::<Both>::default();
        let stopping = Stopping::default();
        let (out_learns, out_learnt) = tokio::sync::mpsc::unbounded_channel();
        let (err_learns, err_learnt) = tokio::sync::mpsc::unbounded_channel();
        let held = Arc::new(Held {
            owner: Starter::from(&context),
            session: context.session_id,
            program,
            launcher_pid: child.id(),
            stdout: Arc::clone(&stdout),
            stderr: Arc::clone(&stderr),
            both: Arc::clone(&both),
            learns: [out_learns, err_learns],
            stopping: stopping.clone(),
            stdin: tokio::sync::Mutex::new(child.stdin.take()),
            stop: Mutex::new(Some(stop_tx)),
            ended: ended_rx,
            protected_paths: Mutex::new(Vec::new()),
            uncovered: std::sync::OnceLock::new(),
        });
        lock(&self.held).insert(process_id, Arc::clone(&held));

        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let registry = Arc::clone(self);
        let endings = self.endings.clone();
        let abandoned = Abandoned::new(
            &writer,
            &clock,
            &artifacts,
            owner,
            process_id,
            vec![
                (Arc::clone(&held.stdout), ArtifactKind::ProcessStdout),
                (Arc::clone(&held.stderr), ArtifactKind::ProcessStderr),
            ],
        )
        .holding(egress)
        .watching(protected.clone())
        .stopped_as(stopping.clone());
        tokio::spawn(async move {
            let abandoned = abandoned;
            // Scrubbed as it arrives, so no read, report or artifact ever
            // holds one of its secrets; and both streams together take what
            // each one's own scrubber lets go.
            let out = Tails {
                stream: stdout,
                both: Some((Arc::clone(&both), out_learnt)),
            };
            let err = Tails {
                stream: stderr,
                both: Some((Arc::clone(&both), err_learnt)),
            };
            let out = tokio::spawn(drain(out_pipe, out, scrubber.clone()));
            let err = tokio::spawn(drain(err_pipe, err, scrubber));
            let (status, exit_code) = tokio::select! {
                waited = child.wait() => {
                    stopping.exited();
                    match waited {
                        Ok(exit) => match exit.code() {
                            Some(code) => (ProcessStatus::Exited, Some(code)),
                            None => (ProcessStatus::Failed, None),
                        },
                        Err(_) => (ProcessStatus::Failed, None),
                    }
                }
                // A stop, or the registry let go of it: the supervisor ends it,
                // the whole sandbox, and records that it did.
                _ = stop_rx => {
                    backend.stop(&mut child).await;
                    (ProcessStatus::Cancelled, None)
                }
            };
            let _ = out.await;
            let _ = err.await;
            both.over();
            // What its cgroup counted.
            let (status, exit_code, limit_reached) = child.events().settle(status, exit_code);
            if let Some(why) = child.uncovered() {
                let _ = held.uncovered.set(why);
            }
            // Nothing of its sandbox runs before its workspace is walked
            // again.
            if protected.is_some() {
                backend.stop(&mut child).await;
            }
            let replaced = child.replaced();
            drop(child);
            let stdout_artifact_id = store(&held.stdout, ArtifactKind::ProcessStdout, &artifacts);
            let stderr_artifact_id = store(&held.stderr, ArtifactKind::ProcessStderr, &artifacts);
            let by_person = stopping.by_person();
            let end = ProcessEnd {
                by_person,
                limit_reached,
                status,
                exit_code,
                stdout_artifact_id,
                stderr_artifact_id,
            };
            // Its gateway ends with it, and what it reached is recorded
            // before its end.
            let abandoned = abandoned.finish_egress().await;
            abandoned.disarm();
            // Its workspace walked before its end is recorded, so a host
            // stopped meanwhile leaves it unended for the next host's
            // recovery to walk.
            let found = last_walk(protected, &replaced, &writer, clock.as_ref()).await;
            record_end(&writer, clock.as_ref(), &owner, process_id, end);
            lock(&held.protected_paths).extend(found);
            let _ = ended_tx.send(Some(Ending {
                status,
                exit_code,
                stdout_artifact_id,
                stderr_artifact_id,
                limit_reached,
                by_person,
            }));
            // Told after the record commits, so a turn woken by it reads the
            // end in the store. No listener is not a failure.
            let _ = endings.send(ProcessEnding {
                process_id,
                session_id: context.session_id,
                agent_id: context.agent_id,
                status,
            });
            registry.forget_oldest_ended(process_id);
            // Whoever follows it and is behind reads the rest first.
            tokio::time::sleep(seen::KEPT_WHOLE_FOR).await;
            both.let_go();
        });
    }

    fn get(&self, process_id: ProcessId, owner: Starter) -> Result<Arc<Held>, HeldError> {
        lock(&self.held)
            .get(&process_id)
            .filter(|h| h.owner == owner)
            .cloned()
            .ok_or(HeldError::NotFound(process_id))
    }

    /// Whether this host holds `process_id` for `owner`.
    pub(crate) fn holds(&self, process_id: ProcessId, owner: Starter) -> bool {
        self.get(process_id, owner).is_ok()
    }

    /// Read both streams from the caller's cursors.
    pub(crate) fn read(
        &self,
        process_id: ProcessId,
        owner: Starter,
        stdout_from: u64,
        stderr_from: u64,
        limit: usize,
    ) -> Result<(StreamRead, StreamRead, Report), HeldError> {
        let held = self.get(process_id, owner)?;
        let limit = limit.clamp(1, MAX_READ_BYTES);
        let out = lock(&held.stdout).read(stdout_from, limit);
        let err = lock(&held.stderr).read(stderr_from, limit);
        Ok((out, err, held.report(process_id)))
    }

    /// Write to standard input, closing it after if asked.
    pub(crate) async fn write(
        &self,
        process_id: ProcessId,
        owner: Starter,
        data: &[u8],
        close: bool,
    ) -> Result<(), HeldError> {
        self.get(process_id, owner)?
            .write(process_id, data, close)
            .await
    }

    /// Deliver `signal` to the command.
    pub(crate) fn signal(
        &self,
        backend: &dyn SandboxBackend,
        process_id: ProcessId,
        owner: Starter,
        signal: ProcessSignal,
    ) -> Result<(), HeldError> {
        self.get(process_id, owner)?
            .signal(backend, process_id, signal, By::Another)
    }

    /// Ask the command to end, then end the sandbox if it has not within
    /// `grace`, and report once it has ended.
    pub(crate) async fn stop(
        &self,
        backend: &dyn SandboxBackend,
        process_id: ProcessId,
        owner: Starter,
        grace: Duration,
    ) -> Result<Report, HeldError> {
        let held = self.get(process_id, owner)?;
        held.stop(backend, grace, By::Another).await;
        Ok(held.report(process_id))
    }

    /// The process `process_id`, whoever started it: for its session's person,
    /// which is for the caller to have judged.
    pub(crate) fn of_person(&self, process_id: ProcessId) -> Option<OfPerson> {
        let held = lock(&self.held).get(&process_id).cloned()?;
        Some(OfPerson { process_id, held })
    }

    /// End the sandbox at once, without first asking the command to end,
    /// and report once its end is recorded: an end the host decided, never
    /// one a command's own exit could be taken for.
    pub(crate) async fn end(
        &self,
        process_id: ProcessId,
        owner: Starter,
    ) -> Result<Report, HeldError> {
        let held = self.get(process_id, owner)?;
        held.stop_now(By::Another).await;
        Ok(held.report(process_id))
    }

    /// Where a held process is.
    pub(crate) fn report(
        &self,
        process_id: ProcessId,
        owner: Starter,
    ) -> Result<Report, HeldError> {
        Ok(self.get(process_id, owner)?.report(process_id))
    }

    /// End every process still running, and return once each end is
    /// recorded: its host is stopping.
    pub(crate) async fn shutdown(&self) {
        let held: Vec<Arc<Held>> = lock(&self.held).values().cloned().collect();
        for process in &held {
            process.stopping.asked(By::Another);
            process.request_stop();
        }
        for process in held {
            let mut ended = process.ended.clone();
            let _ = ended.wait_for(Option::is_some).await;
        }
    }

    /// End every process held for `session`, recording each as a host
    /// stopping records it: its session is closing. Returns once every end
    /// is recorded.
    pub(crate) async fn shutdown_session(&self, session: SessionId) {
        self.end_where(|h| h.session == session).await;
    }

    /// The same, for every process `owner` started: its work is over.
    pub(crate) async fn shutdown_of(&self, owner: Starter) {
        self.end_where(|h| h.owner == owner).await;
    }

    async fn end_where(&self, which: impl Fn(&Held) -> bool) {
        let held: Vec<Arc<Held>> = lock(&self.held)
            .values()
            .filter(|h| which(h))
            .cloned()
            .collect();
        for process in &held {
            process.stopping.asked(By::Another);
            process.request_stop();
        }
        for process in held {
            let mut ended = process.ended.clone();
            let _ = ended.wait_for(Option::is_some).await;
        }
    }

    /// Let go of the oldest ended processes beyond [`KEPT_ENDED`].
    fn forget_oldest_ended(&self, just_ended: ProcessId) {
        let mut order = lock(&self.ended_order);
        order.push_back(just_ended);
        while order.len() > KEPT_ENDED {
            if let Some(oldest) = order.pop_front() {
                lock(&self.held).remove(&oldest);
            }
        }
    }
}

impl Held {
    fn request_stop(&self) {
        if let Some(stop) = lock(&self.stop).take() {
            let _ = stop.send(());
        }
    }

    /// Wait until its end is recorded.
    async fn is_over(&self) {
        let mut ended = self.ended.clone();
        let _ = ended.wait_for(Option::is_some).await;
    }

    /// Ask it to end for `by`, then end its sandbox where it has not within
    /// `grace`; once its end is recorded, return.
    async fn stop(&self, backend: &dyn SandboxBackend, grace: Duration, by: By) {
        if self.ending().is_some() {
            return;
        }
        self.stopping.asked(by);
        if let Some(pid) = self.launcher_pid {
            let _ = backend.signal(pid, ProcessSignal::Terminate);
        }
        if tokio::time::timeout(grace, self.is_over()).await.is_err() {
            self.request_stop();
        }
        self.is_over().await;
    }

    /// End its sandbox for `by`, without asking it first.
    async fn stop_now(&self, by: By) {
        if self.ending().is_some() {
            return;
        }
        self.stopping.asked(by);
        self.request_stop();
        self.is_over().await;
    }

    fn signal(
        &self,
        backend: &dyn SandboxBackend,
        process_id: ProcessId,
        signal: ProcessSignal,
        by: By,
    ) -> Result<(), HeldError> {
        let Some(pid) = self.launcher_pid.filter(|_| self.ending().is_none()) else {
            return Err(HeldError::Ended(process_id));
        };
        self.stopping
            .signalled(by, || backend.signal(pid, signal))
            .map_err(|e| HeldError::Signal(e.to_string()))
    }

    /// Write `data` to its standard input, closing it after where asked, within
    /// [`TAKEN_IN_WITHIN`]: one that reads none of it holds nobody for longer.
    async fn write(
        &self,
        process_id: ProcessId,
        data: &[u8],
        close: bool,
    ) -> Result<(), HeldError> {
        if self.ending().is_some() {
            return Err(HeldError::Ended(process_id));
        }
        let by = tokio::time::Instant::now() + TAKEN_IN_WITHIN;
        let not_reading = |taken| HeldError::NotReading {
            process_id,
            taken,
            given: data.len(),
        };
        let Ok(mut stdin) = tokio::time::timeout_at(by, self.stdin.lock()).await else {
            return Err(not_reading(0));
        };
        let pipe = stdin
            .as_mut()
            .ok_or(HeldError::StdinClosed { process_id })?;
        let mut taken = 0;
        while taken < data.len() {
            match tokio::time::timeout_at(by, pipe.write(&data[taken..])).await {
                Ok(Ok(0) | Err(_)) => return Err(HeldError::StdinClosed { process_id }),
                Ok(Ok(more)) => taken += more,
                Err(_) => return Err(not_reading(taken)),
            }
        }
        if close {
            *stdin = None;
        }
        Ok(())
    }
}

/// A process as its session's person reaches it (`HeldProcesses::of_person`).
#[derive(Debug)]
pub struct OfPerson {
    process_id: ProcessId,
    held: Arc<Held>,
}

impl OfPerson {
    /// The last line it printed that holds anything.
    #[must_use]
    pub fn last_line(&self) -> String {
        self.held.both.last_line()
    }

    /// What both its streams printed from the byte `from` on, or last where none is named:
    /// `limit` bytes at the most, and never more than [`MAX_READ_BYTES`].
    #[must_use]
    pub fn look(&self, from: Option<u64>, limit: usize) -> Look {
        self.held.both.look(from, limit.min(MAX_READ_BYTES))
    }

    /// Wait until it has printed more than `seen` bytes in all, or its end is recorded.
    pub async fn more_than(&self, seen: u64) {
        self.held.both.more_than(seen).await;
        if self.look(Some(seen), 0).total <= seen {
            self.held.is_over().await;
        }
    }

    /// Where it is.
    #[must_use]
    pub fn report(&self) -> Report {
        self.held.report(self.process_id)
    }

    /// Ask it to end, and end it after `grace` where it has not.
    pub async fn stop(&self, backend: &dyn SandboxBackend, grace: Duration) -> Report {
        self.held.stop(backend, grace, By::Person).await;
        self.report()
    }

    /// End it at once.
    pub async fn stop_now(&self) -> Report {
        self.held.stop_now(By::Person).await;
        self.report()
    }

    /// Send it `signal`, one it may survive.
    ///
    /// # Errors
    ///
    /// [`HeldError`], where it has ended or the signal cannot be delivered.
    pub fn signal(
        &self,
        backend: &dyn SandboxBackend,
        signal: ProcessSignal,
    ) -> Result<(), HeldError> {
        self.held
            .signal(backend, self.process_id, signal, By::Person)
    }

    /// Type `data` to it, and end its input after where `close`. A `secret` is taken out of what
    /// it prints from now on, as one it was given is.
    ///
    /// # Errors
    ///
    /// [`HeldError`], where it has ended, its input is closed, or it does not read.
    pub async fn type_in(
        &self,
        data: &[u8],
        secret: Option<&[u8]>,
        close: bool,
    ) -> Result<(), HeldError> {
        if let Some(secret) = secret {
            for learns in &self.held.learns {
                let _ = learns.send(Secret::new(secret.to_vec()));
            }
        }
        self.held.write(self.process_id, data, close).await
    }
}

/// A process whose standard input and output are a channel rather than
/// output: a kernel. Registered and ended like any other process, and never
/// among those the process tools can reach.
#[derive(Debug)]
pub struct Channelled {
    /// The registered process.
    pub process_id: ProcessId,
    /// Its standard input, the host's end of the channel to it.
    pub stdin: tokio::process::ChildStdin,
    /// Its standard output, the channel from it.
    pub stdout: tokio::process::ChildStdout,
    /// Stopping it, and learning how it ended.
    pub control: Arc<ChannelControl>,
    /// What its channel's reader scrubs from what it says: the values and
    /// stand-ins an extension's process holds of its own
    /// ([`crate::scrub::lines`]); nothing for a kernel's, which holds none. Its
    /// standard error is scrubbed by the same before it is kept.
    pub scrubber: Scrubber,
    /// What the host tells its egress gateway while it runs, for a browser.
    pub gateway: Option<crate::egress::Told>,
}

/// Stopping a channelled process, and learning how it ended.
#[derive(Debug)]
pub struct ChannelControl {
    stop: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    ended: tokio::sync::watch::Receiver<Option<Ending>>,
    stderr: Arc<Mutex<Stream>>,
}

impl ChannelControl {
    /// End it, the whole sandbox, now. Its end is recorded `CANCELLED`.
    pub fn stop(&self) {
        if let Some(stop) = lock(&self.stop).take() {
            let _ = stop.send(());
        }
    }

    /// How it ended, if it has.
    #[must_use]
    pub fn ending(&self) -> Option<Ending> {
        *self.ended.borrow()
    }

    /// Wait for it to end, and say how.
    pub async fn ended(&self) -> Option<Ending> {
        let mut ended = self.ended.clone();
        let _ = ended.wait_for(Option::is_some).await;
        self.ending()
    }

    /// What it writes to standard error, as it does.
    #[must_use]
    pub fn printing(&self) -> crate::capability::dispatch::Printing {
        let stderr = Arc::clone(&self.stderr);
        crate::capability::dispatch::Printing::new(move |bytes| {
            let stream = lock(&stderr);
            let from = stream.total.saturating_sub(bytes as u64);
            let tail = stream.read(from, bytes).text;
            let whole = crate::capability::dispatch::from_a_line(tail.as_bytes(), from > 0);
            String::from_utf8_lossy(whole).into_owned()
        })
    }

    /// The end of what it wrote to standard error, for a failure's report.
    #[must_use]
    pub fn stderr_tail(&self, limit: usize) -> String {
        let stream = lock(&self.stderr);
        let from = stream.total.saturating_sub(limit as u64);
        stream.read(from, limit).text
    }
}

/// Supervise a launched channelled process: drain its standard error, end it
/// when asked, and record its end when it comes.
pub(crate) fn supervise_channel(adoption: Adoption) -> Channelled {
    let Adoption {
        process_id,
        owner,
        program: _,
        mut child,
        backend,
        writer,
        clock,
        artifacts,
        protected,
        scrubber,
        // A kernel's holds none; a local server's or a skill's runner's, what
        // its declaration was granted for this launch, ended and recorded
        // before its end, as a held process's is.
        egress,
    } = adoption;
    let stdin = child
        .stdin
        .take()
        .expect("a channelled process is spawned with stdin");
    let stdout = child
        .stdout
        .take()
        .expect("a channelled process is spawned with stdout");
    let stderr = Arc::new(Mutex::new(Stream::default()));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (ended_tx, ended_rx) = tokio::sync::watch::channel(None);
    let control = Arc::new(ChannelControl {
        stop: Mutex::new(Some(stop_tx)),
        ended: ended_rx,
        stderr: Arc::clone(&stderr),
    });
    let err_pipe = child.stderr.take();
    let abandoned = Abandoned::new(
        &writer,
        &clock,
        &artifacts,
        owner,
        process_id,
        vec![(Arc::clone(&stderr), ArtifactKind::ProcessStderr)],
    )
    .holding(egress)
    .watching(protected.clone());
    let channel_scrubber = scrubber.clone();
    tokio::spawn(async move {
        let abandoned = abandoned;
        let err = tokio::spawn(drain(err_pipe, Tails::alone(&stderr), scrubber));
        // Biased: a process that has exited when a stop arrives is recorded
        // as it ended, never as stopped.
        let (status, exit_code) = tokio::select! {
            biased;
            waited = child.wait() => match waited {
                Ok(exit) => match exit.code() {
                    Some(code) => (ProcessStatus::Exited, Some(code)),
                    None => (ProcessStatus::Failed, None),
                },
                Err(_) => (ProcessStatus::Failed, None),
            },
            _ = stop_rx => {
                backend.stop(&mut child).await;
                (ProcessStatus::Cancelled, None)
            }
        };
        let _ = err.await;
        // What its cgroup counted.
        let (status, exit_code, limit_reached) = child.events().settle(status, exit_code);
        // Beside what it said last, where a failure's report is read.
        if let Some(why) = child.uncovered() {
            let said = crate::capability::process::uncovered_notice(&why);
            lock(&stderr).push(format!("\n{said}\n").as_bytes());
        }
        if protected.is_some() {
            backend.stop(&mut child).await;
        }
        let replaced = child.replaced();
        drop(child);
        let stderr_artifact_id = store(&stderr, ArtifactKind::ProcessStderr, &artifacts);
        let end = ProcessEnd {
            by_person: false,
            limit_reached,
            status,
            exit_code,
            stdout_artifact_id: None,
            stderr_artifact_id,
        };
        // Its gateway, if it held one, ends with it, and what it reached is
        // recorded before its end.
        let abandoned = abandoned.finish_egress().await;
        abandoned.disarm();
        // Told at its session's next root turn, and walked before its end is
        // recorded, as a held process is.
        let _ = last_walk(protected, &replaced, &writer, clock.as_ref()).await;
        record_end(&writer, clock.as_ref(), &owner, process_id, end);
        let _ = ended_tx.send(Some(Ending {
            status,
            exit_code,
            stdout_artifact_id: None,
            stderr_artifact_id,
            limit_reached,
            by_person: false,
        }));
    });
    Channelled {
        process_id,
        stdin,
        stdout,
        control,
        scrubber: channel_scrubber,
        gateway: None,
    }
}

/// Record that every process a predecessor left running is `LOST`: no
/// supervisor survived to confirm it. Run when a host starts, before it
/// launches anything, each end caused by `cause`, the host's recovery. Returns
/// the processes recorded.
///
/// # Errors
///
/// Returns the store's error if the processes cannot be read.
pub fn recover_processes(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    cause: &DeferredCause,
) -> StoreResult<Vec<ProcessId>> {
    let mut lost = Vec::new();
    for process in process_repo::list_unended(&db.reader()?)? {
        let end = ProcessEnd {
            by_person: false,
            limit_reached: None,
            status: ProcessStatus::Lost,
            exit_code: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        };
        // An agent's process on its task's stream; a plugin's run's on the
        // plugin's.
        let stream = match (process.task_id, process.plugin_instance_id) {
            (Some(task), _) => StreamRef::task(task),
            (None, Some(instance)) => {
                match oath_store::repository::plugin::get(&db.reader()?, instance)? {
                    Some(run) => StreamRef::extension(run.extension_id),
                    None => StreamRef::system(),
                }
            }
            (None, None) => StreamRef::system(),
        };
        let mut event = NewEvent::builder(
            stream,
            clock.now(),
            DomainEvent::ProcessEnded(ProcessEnded {
                by_person: end.by_person,
                limit_reached: end.limit_reached,
                process_id: process.id,
                status: end.status,
                exit_code: None,
                stdout_artifact_id: None,
                stderr_artifact_id: None,
            }),
        );
        if let (Some(task), Some(agent), Some(workspace)) = (
            process.task_id,
            process.owner_agent_id,
            process.workspace_id,
        ) {
            event = event.task(task).agent(agent).workspace(workspace);
        }
        let event = match cause.id()? {
            Some(cause) => event.caused_by(cause),
            None => event,
        }
        .build();
        match writer.commit(
            event,
            vec![StateMutation::EndProcess {
                process_id: process.id,
                end,
            }],
        ) {
            Ok(_) => lost.push(process.id),
            // Ended meanwhile by someone else: not this recovery's to record.
            Err(oath_store::StoreError::InvalidTransition { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(lost)
}

/// Walk, for a host's recovery, the workspace of each process in `lost`,
/// those a stopped host left unended and recovery has just ended `LOST`,
/// and quarantine every `.git`, `.oath` and directory git takes as a
/// repository its launch did not bind. A process's end is recorded only once
/// its workspace was walked again, so a host that stopped before that walk,
/// killed while the process ran or during the walk itself, left it unended;
/// nothing else would ever walk for it, and a hook it planted would run on the
/// host the next time the person typed a git command there.
///
/// Only a process whose recorded spec mounted a root's folder writable is
/// walked, judged by the places its spec bound read-only
/// ([`crate::protected::recover`]): a view's `.git` never leaves its view,
/// since no change set carries one, and a read-only or hidden workspace had
/// nothing created in it. Each walk that finds anything records
/// `workspace.protected_path.attempted`, on the process's operation's stream
/// or its task's, caused by `cause`, so the session's next root turn is told.
/// Run after the sandboxes a dead host left were ended, so nothing is still
/// writing. Returns how many walks found anything.
///
/// # Errors
///
/// Returns the store's error if the records cannot be read; a workspace
/// that cannot be walked everywhere is recorded so, and one whose record
/// is refused is logged, and the next walked.
pub fn recover_protected_paths(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    cause: &DeferredCause,
    lost: &[ProcessId],
    quarantine: &crate::protected::Quarantine,
) -> StoreResult<usize> {
    use oath_core::sandbox::{MountAccess, MountSource};
    use oath_store::repository::{
        sandbox as sandbox_repo, session as session_repo, task as task_repo, workspace,
    };
    let workspace_target = crate::sandbox::WORKSPACE_TARGET;
    let mut walked_any = 0;
    for &process_id in lost {
        let reader = db.reader()?;
        let Some(process) = process_repo::get(&reader, process_id)? else {
            continue;
        };
        let (Some(task_id), Some(agent_id), Some(workspace_id)) = (
            process.task_id,
            process.owner_agent_id,
            process.workspace_id,
        ) else {
            continue;
        };
        let Some(root) = workspace::get(&reader, workspace_id)?.and_then(|w| w.host_path) else {
            continue;
        };
        let Some(sandbox) = sandbox_repo::get(&reader, process.sandbox_id)? else {
            continue;
        };
        let writable = sandbox.spec.mounts.iter().any(|mount| {
            mount.source == MountSource::Workspace
                && mount.target == workspace_target
                && mount.access == MountAccess::ReadWrite
        });
        if !writable {
            continue;
        }
        let prefix = format!("{workspace_target}/");
        let bound: Vec<String> = sandbox
            .spec
            .mounts
            .iter()
            .filter(|mount| mount.source == MountSource::ProtectedPath)
            .filter_map(|mount| mount.target.strip_prefix(&prefix).map(str::to_owned))
            .collect();
        let Some(task) = task_repo::get(&reader, task_id)? else {
            continue;
        };
        let principal = session_repo::get(&reader, task.session_id)?.map(|s| s.principal_id);
        drop(reader);
        let walked =
            crate::protected::recover(std::path::Path::new(&root), &bound, process_id, quarantine);
        if walked.is_empty() {
            continue;
        }
        walked_any += 1;
        tracing::warn!(process = %process_id, found = walked.found.len(),
            incomplete = walked.incomplete,
            "a process a stopped host left unwalked had created protected paths; set aside");
        let stream = match process.operation_id {
            Some(operation) => StreamRef::operation(operation),
            None => StreamRef::task(task_id),
        };
        let mut event = NewEvent::builder(
            stream,
            clock.now(),
            DomainEvent::ProtectedPathAttempt(
                ProtectedPathAttempt::new(
                    process_id,
                    workspace_id,
                    process.operation_id,
                    &walked.found,
                )
                .with_modes_restored(&walked.restored)
                .with_incomplete(walked.incomplete),
            ),
        );
        if let Some(principal) = principal {
            event = event.principal(principal);
        }
        let event = event
            .session(task.session_id)
            .task(task_id)
            .agent(agent_id)
            .workspace(workspace_id);
        let event = match cause.id()? {
            Some(cause) => event.caused_by(cause),
            None => event,
        }
        .build();
        // What was moved stays moved whether or not it is recorded, so a
        // record refused is logged and the next process is walked: one
        // refusal stopping the host's start would leave every later one's
        // planted paths in place, never walked again.
        if let Err(error) = writer.commit(event, Vec::new()) {
            tracing::error!(%error, process = %process_id,
                "could not record workspace.protected_path.attempted for a process a stopped host left");
        }
    }
    Ok(walked_any)
}

/// Walk a process's workspace once more at its end, quarantining what it
/// created, and record what was found. Nothing for a process with no writable
/// workspace. Of what was `replaced` while it ran, its person is told: it may be
/// theirs.
pub(crate) async fn last_walk(
    protected: Option<Arc<ProtectedWatch>>,
    replaced: &crate::sandbox::covers::told::Replaced,
    writer: &EventWriter,
    clock: &dyn Clock,
) -> Vec<ProtectedPathFound> {
    let Some(watch) = protected else {
        return Vec::new();
    };
    let walking = Arc::clone(&watch);
    let walked = tokio::task::spawn_blocking(move || walking.check(true))
        .await
        .unwrap_or_default();
    let (context, process_id) = (watch.context(), watch.process_id());
    record_attempt(writer, clock, context, process_id, &walked);
    if let Some(set_aside) = replaced.set_aside(
        &walked.found,
        process_id,
        context.operation.map(|operation| operation.operation_id),
        watch.kept_in().as_deref(),
    ) {
        let event = crate::supervisor::attributed(
            NewEvent::builder(
                crate::supervisor::stream_of(context),
                clock.now(),
                DomainEvent::SandboxCoverChanged(set_aside),
            ),
            context,
        );
        if let Err(error) = writer.commit(event, Vec::new()) {
            tracing::error!(%error, %process_id, "could not record sandbox.cover.changed");
        }
    }
    walked.found
}

/// Record `workspace.protected_path.attempted` for what one walk of
/// `process_id`'s workspace found, the directories whose owner's read and
/// search it gave back, and whether it could not look everywhere, on its
/// operation's stream or its task's, as its end is. Nothing when there was none
/// of these.
pub(crate) fn record_attempt(
    writer: &EventWriter,
    clock: &dyn Clock,
    context: &CapabilityContext,
    process_id: ProcessId,
    walked: &Walked,
) {
    if walked.is_empty() {
        return;
    }
    let stream = match context.operation {
        Some(operation) => StreamRef::operation(operation.operation_id),
        None => StreamRef::task(context.task_id),
    };
    let builder = NewEvent::builder(
        stream,
        clock.now(),
        DomainEvent::ProtectedPathAttempt(
            ProtectedPathAttempt::new(
                process_id,
                context.workspace_id,
                context.operation.map(|o| o.operation_id),
                &walked.found,
            )
            .with_modes_restored(&walked.restored)
            .with_incomplete(walked.incomplete),
        ),
    )
    .principal(context.principal_id)
    .session(context.session_id)
    .task(context.task_id)
    .agent(context.agent_id)
    .workspace(context.workspace_id);
    let event = match context.operation {
        Some(operation) => builder.caused_by(operation.requested_by),
        None => builder,
    }
    .build();
    if let Err(error) = writer.commit(event, Vec::new()) {
        tracing::warn!(%error, %process_id, "could not record workspace.protected_path.attempted");
    }
}

impl HeldProcesses {
    /// Note that a walk at a root turn's end set aside `found` of a held
    /// process's, so its report tells the agent.
    pub(crate) fn note_protected(&self, process_id: ProcessId, found: &[ProtectedPathFound]) {
        if found.is_empty() {
            return;
        }
        if let Some(held) = lock(&self.held).get(&process_id) {
            lock(&held.protected_paths).extend(found.iter().cloned());
        }
    }
}

/// Record a process's end, and its sandbox's.
///
/// A record that fails to commit leaves the process `RUNNING` in the store
/// after it has ended, which is what [`recover_processes`] finds; it is logged
/// rather than raised, because the process has already done what it did.
pub(crate) fn record_end(
    writer: &EventWriter,
    clock: &dyn Clock,
    owner: &ProcessOwner,
    process_id: ProcessId,
    end: ProcessEnd,
) {
    let context = match owner {
        ProcessOwner::Agent(context) => context,
        // A plugin's run's process ends on its plugin's stream, attributed
        // to no session.
        ProcessOwner::Plugin { extension_id, .. } => {
            let event = NewEvent::builder(
                StreamRef::extension(*extension_id),
                clock.now(),
                DomainEvent::ProcessEnded(ProcessEnded {
                    by_person: end.by_person,
                    limit_reached: end.limit_reached,
                    process_id,
                    status: end.status,
                    exit_code: end.exit_code,
                    stdout_artifact_id: end.stdout_artifact_id,
                    stderr_artifact_id: end.stderr_artifact_id,
                }),
            )
            .build();
            if let Err(error) =
                writer.commit(event, vec![StateMutation::EndProcess { process_id, end }])
            {
                tracing::warn!(%error, %process_id, "could not record process.ended");
            }
            return;
        }
    };
    let stream = match context.operation {
        Some(operation) => StreamRef::operation(operation.operation_id),
        None => StreamRef::task(context.task_id),
    };
    let builder = NewEvent::builder(
        stream,
        clock.now(),
        DomainEvent::ProcessEnded(ProcessEnded {
            by_person: end.by_person,
            limit_reached: end.limit_reached,
            process_id,
            status: end.status,
            exit_code: end.exit_code,
            stdout_artifact_id: end.stdout_artifact_id,
            stderr_artifact_id: end.stderr_artifact_id,
        }),
    )
    .principal(context.principal_id)
    .session(context.session_id)
    .task(context.task_id)
    .agent(context.agent_id)
    .workspace(context.workspace_id);
    let mut event = match context.operation {
        Some(operation) => builder.caused_by(operation.requested_by),
        None => builder,
    }
    .build();
    // The grants the process held of its own end with it, in the same
    // commit: their lifetime runs to the process's end. The grant sweep ends
    // any a host's death left.
    event.id = writer.ids().next();
    let ended_id = event.id;
    let mut batch = vec![(event, vec![StateMutation::EndProcess { process_id, end }])];
    match writer.database().reader().and_then(|reader| {
        oath_store::repository::grant::list_active_for_subject(
            &reader,
            oath_core::capability::GrantSubject::Process(process_id),
        )
    }) {
        Ok(grants) => {
            for grant in grants {
                batch.push((
                    NewEvent::builder(
                        StreamRef::capability(grant.id),
                        clock.now(),
                        DomainEvent::CapabilityGrantInvalidated(
                            oath_core::event::CapabilityGrantInvalidated {
                                grant_id: grant.id,
                                reason: "its process has ended".to_owned(),
                            },
                        ),
                    )
                    .principal(context.principal_id)
                    .session(context.session_id)
                    .task(context.task_id)
                    .agent(context.agent_id)
                    .caused_by(ended_id)
                    .build(),
                    vec![StateMutation::InvalidateCapabilityGrant { grant_id: grant.id }],
                ));
            }
        }
        Err(error) => {
            tracing::warn!(%error, %process_id, "could not read the grants a process held");
        }
    }
    if let Err(error) = writer.commit_all(batch) {
        tracing::warn!(%error, %process_id, "could not record process.ended");
    }
}

/// Where what a pipe holds goes.
struct Tails {
    stream: Arc<Mutex<Stream>>,
    /// Both of a held process's streams together, and the secrets its person types.
    both: Option<(Arc<Both>, tokio::sync::mpsc::UnboundedReceiver<Secret>)>,
}

impl Tails {
    /// Into `stream` and nowhere else.
    fn alone(stream: &Arc<Mutex<Stream>>) -> Self {
        Self {
            stream: Arc::clone(stream),
            both: None,
        }
    }

    fn push(&self, scrubbed: &[u8]) {
        lock(&self.stream).push(scrubbed);
        if let Some((both, _)) = &self.both {
            both.push(scrubbed);
        }
    }

    /// Have `scrubber` take out what its person typed by now: it was told before the process
    /// was, so before anything the process could have printed of it.
    fn learn(&mut self, scrubber: &mut Scrubber) {
        if let Some((_, learnt)) = &mut self.both {
            while let Ok(secret) = learnt.try_recv() {
                scrubber.also(&secret);
            }
        }
    }
}

/// Read a pipe to its end into `into`, each piece through `scrubber` first.
async fn drain(
    pipe: Option<impl tokio::io::AsyncRead + Unpin>,
    mut into: Tails,
    mut scrubber: Scrubber,
) {
    use tokio::io::AsyncReadExt as _;
    let Some(mut pipe) = pipe else {
        return;
    };
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                into.learn(&mut scrubber);
                into.push(&scrubber.feed(&buffer[..read]));
            }
        }
    }
    into.push(&scrubber.finish());
}

/// Store a stream's retained bytes, if there are any. A failure to store is
/// logged, not raised: the process has ended either way.
/// Records a process's end if the task supervising it is dropped before it
/// does: the async runtime it ran on stopped. Its sandbox is ended as the
/// child is dropped ([`SandboxedChild`]), so the process is ended `CANCELLED`, as
/// a host that stops ends its processes, with what its streams kept. Without this
/// a process whose supervisor vanished stays `RUNNING` until the next host start
/// calls it `LOST`, which is later and less true.
struct Abandoned {
    armed: Option<AbandonedEnd>,
}

struct AbandonedEnd {
    /// The process's egress gateway, ended and recorded before its end.
    egress: Option<crate::egress::EgressGateway>,
    /// Its writable workspace's protected paths, walked once more before
    /// its end is recorded.
    protected: Option<Arc<ProtectedWatch>>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    artifacts: Arc<dyn ArtifactStore>,
    owner: ProcessOwner,
    process_id: ProcessId,
    streams: Vec<(Arc<Mutex<Stream>>, ArtifactKind)>,
    /// Who had asked it to end by then.
    stopping: Stopping,
}

impl Abandoned {
    fn new(
        writer: &Arc<EventWriter>,
        clock: &Arc<dyn Clock>,
        artifacts: &Arc<dyn ArtifactStore>,
        owner: ProcessOwner,
        process_id: ProcessId,
        streams: Vec<(Arc<Mutex<Stream>>, ArtifactKind)>,
    ) -> Self {
        Self {
            armed: Some(AbandonedEnd {
                egress: None,
                protected: None,
                writer: Arc::clone(writer),
                clock: Arc::clone(clock),
                artifacts: Arc::clone(artifacts),
                owner,
                process_id,
                streams,
                stopping: Stopping::default(),
            }),
        }
    }

    /// The same, for one whose end says who asked for it.
    fn stopped_as(mut self, stopping: Stopping) -> Self {
        if let Some(end) = self.armed.as_mut() {
            end.stopping = stopping;
        }
        self
    }

    /// The same, holding the process's egress gateway, which ends, and is
    /// recorded, before the process's end however the task ends.
    fn holding(mut self, egress: Option<crate::egress::EgressGateway>) -> Self {
        if let Some(end) = self.armed.as_mut() {
            end.egress = egress;
        }
        self
    }

    /// The same, walking the process's workspace once more before its end
    /// is recorded however the task ends, as the task itself does.
    fn watching(mut self, protected: Option<Arc<ProtectedWatch>>) -> Self {
        if let Some(end) = self.armed.as_mut() {
            end.protected = protected;
        }
        self
    }

    /// End the process's egress gateway, recording what it reached.
    async fn finish_egress(mut self) -> Self {
        if let Some(egress) = self.armed.as_mut().and_then(|end| end.egress.take()) {
            egress.finish().await;
        }
        self
    }

    /// The task is recording the end itself.
    fn disarm(mut self) {
        self.armed = None;
    }
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        let Some(mut end) = self.armed.take() else {
            return;
        };
        // Its gateway first, so what it reached is recorded before its end.
        drop(end.egress.take());
        let (mut stdout_artifact_id, mut stderr_artifact_id) = (None, None);
        for (stream, kind) in &end.streams {
            let stored = store(stream, kind.clone(), &end.artifacts);
            if matches!(kind, ArtifactKind::ProcessStdout) {
                stdout_artifact_id = stored;
            } else {
                stderr_artifact_id = stored;
            }
        }
        tracing::warn!(
            process_id = %end.process_id,
            "a process's supervisor was dropped; recording it ended"
        );
        // Its workspace walked before its end is recorded, as the task does:
        // its sandbox is being ended by its own drop, so what the walk finds
        // is what the process left.
        if let Some(watch) = end.protected.take() {
            let walked = watch.check(true);
            record_attempt(
                &end.writer,
                end.clock.as_ref(),
                watch.context(),
                watch.process_id(),
                &walked,
            );
        }
        record_end(
            &end.writer,
            end.clock.as_ref(),
            &end.owner,
            end.process_id,
            ProcessEnd {
                by_person: end.stopping.by_person(),
                limit_reached: None,
                status: ProcessStatus::Cancelled,
                exit_code: None,
                stdout_artifact_id,
                stderr_artifact_id,
            },
        );
    }
}

fn store(
    stream: &Mutex<Stream>,
    kind: ArtifactKind,
    artifacts: &Arc<dyn ArtifactStore>,
) -> Option<ArtifactId> {
    let bytes: Vec<u8> = lock(stream).retained.iter().copied().collect();
    if bytes.is_empty() {
        return None;
    }
    match artifacts.put(&bytes, PutRequest::new(kind, "text/plain")) {
        Ok(artifact) => Some(artifact.id),
        Err(error) => {
            tracing::warn!(%error, "a long-running process's output could not be stored");
            None
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_keeps_its_latest_bytes_and_says_what_it_let_go() {
        let mut stream = Stream::default();
        stream.push(&vec![b'a'; RETAINED_OUTPUT_BYTES]);
        stream.push(b"tail");
        assert_eq!(stream.total, RETAINED_OUTPUT_BYTES as u64 + 4);
        assert_eq!(stream.start, 4);
        let from_start = stream.read(0, 8);
        assert_eq!(from_start.skipped, 4, "the first four bytes are gone");
        assert_eq!(from_start.from, 4);
        let end = stream.read(stream.total - 4, 100);
        assert_eq!(end.text, "tail");
        assert_eq!(end.to, stream.total);
        assert_eq!(
            stream.read(stream.total + 10, 5).text,
            "",
            "past the end reads nothing"
        );
    }
}
