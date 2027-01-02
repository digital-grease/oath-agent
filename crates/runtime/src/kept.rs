//! The programs a session's agents keep running in the background, as their person reaches them: a
//! list, what each prints, and its end.
//!
//! An agent reaches what it started, and nothing else, through its tools and its grants. Its person
//! reaches every one of their own sessions', with no grant: it was started for them. Another
//! person's, a kernel, a server and an identity nobody has are answered alike, so that none is said
//! to be there.
//!
//! One that has ended is known from the store once its host holds it no more, or was another: what
//! it printed last is two artifacts, one of each stream.

use std::sync::Arc;
use std::time::Duration;

use oath_core::Timestamp;
use oath_core::ids::{AgentId, ArtifactId, PrincipalId, ProcessId, ProgramTaskId, SessionId};
use oath_core::process::{Process, ProcessStatus};
use oath_execution::ProcessSupervisor;
use oath_execution::background::{OfPerson, as_typed};
use oath_execution::capability::process::{DEFAULT_STOP_GRACE_MS, MAX_STDIN_BYTES};
use oath_execution::sandbox::ProcessSignal;
use oath_store::Database;
use oath_store::artifact::ArtifactStore;
use oath_store::repository::{
    agent as agent_repo, extension as extension_repo, process as process_repo,
    program_task as program_repo, session as session_repo, task as task_repo,
};

use crate::error::{RuntimeError, RuntimeResult};

/// How many of those that have ended are listed, the latest.
///
/// **Provisional**: what a person is likely to ask after.
const ENDED_LISTED: u32 = 20;

/// The longest a look waits for more.
pub const MAX_WAIT: Duration = Duration::from_secs(10);

/// The soonest a look that waits is answered: one that prints without pause is not a request a line.
///
/// **Provisional**: as fast as a person sees what they read change.
const NO_SOONER: Duration = Duration::from_millis(250);

/// The shortest secret taken out of what a program prints. A shorter one is as likely to be part of
/// any word.
const SHORTEST_SECRET: usize = 4;

/// Whose a kept program is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keeper {
    /// The agent in whose name it runs.
    pub agent_id: AgentId,
    /// What a worker was given to do, or an agent program's name; none for the session's own agent.
    pub worker: Option<String>,
    /// The agent program's task, where one keeps it.
    pub program_task: Option<ProgramTaskId>,
}

/// How one ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct End {
    /// As its record says it.
    pub status: ProcessStatus,
    /// Its exit code, where it exited.
    pub exit_code: Option<i32>,
    /// When, where that is recorded.
    pub at: Option<Timestamp>,
    /// Whether its person stopped it.
    pub by_person: bool,
}

impl End {
    /// `process`'s, where it has ended.
    fn of(process: &Process) -> Option<Self> {
        process.status.is_terminal().then_some(Self {
            status: process.status,
            exit_code: process.exit_code,
            at: process.ended_at,
            by_person: process.by_person,
        })
    }
}

/// One kept program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// It.
    pub id: ProcessId,
    /// Whose it is.
    pub keeper: Keeper,
    /// What it runs, as a person would type it.
    pub command: String,
    /// Since when.
    pub started_at: Timestamp,
    /// The last line it printed, for one this host holds.
    pub last_line: String,
    /// How it ended, where it has.
    pub ended: Option<End>,
}

/// What a look at one returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Looked {
    /// Where the text begins, in all it printed.
    pub from: u64,
    /// Where it ends: where the next look goes on.
    pub to: u64,
    /// What it printed there.
    pub text: String,
    /// Bytes before it that are kept no longer.
    pub skipped: u64,
    /// Whether there is more to read now.
    pub more: bool,
    /// How it ended, where it has and there is nothing more to read.
    pub ended: Option<End>,
    /// Whether it is from the record of one no host holds: its standard output and then its
    /// standard error, each what was kept of it.
    pub from_record: bool,
}

/// What a person may send one that it may survive, or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Ask it to end, and end it where it has not in five seconds.
    Stop,
    /// End it now.
    StopNow,
    /// Ctrl-C.
    Interrupt,
    /// A hang-up, which a server takes for reading its settings again.
    Reload,
}

/// What a person types to one.
pub struct Typed {
    /// The words. Shown nowhere.
    pub text: zeroize::Zeroizing<String>,
    /// Whether they are a secret, to be taken out of what it prints from now on.
    pub secret: bool,
    /// Whether a line's end follows them.
    pub line: bool,
    /// Whether that is the end of its input.
    pub close: bool,
}

impl Typed {
    /// `text`, and nothing else said of it.
    #[must_use]
    pub fn words(text: String) -> Self {
        Self {
            text: zeroize::Zeroizing::new(text),
            secret: false,
            line: false,
            close: false,
        }
    }
}

impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Typed")
            .field("bytes", &self.text.len())
            .field("close", &self.close)
            .finish_non_exhaustive()
    }
}

/// The kept programs of a host, for the people whose sessions they are of.
#[derive(Debug, Clone)]
pub struct KeptPrograms {
    db: Arc<Database>,
    supervisor: Arc<ProcessSupervisor>,
    artifacts: Arc<dyn ArtifactStore>,
}

impl KeptPrograms {
    pub(crate) const fn new(
        db: Arc<Database>,
        supervisor: Arc<ProcessSupervisor>,
        artifacts: Arc<dyn ArtifactStore>,
    ) -> Self {
        Self {
            db,
            supervisor,
            artifacts,
        }
    }

    /// Those of `by`'s session `session_id` that run, oldest first, and then the latest that ended.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for a session that is not `by`'s, and the store's
    /// error.
    pub fn of_session(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<Vec<Kept>> {
        let reader = self.db.reader()?;
        if !session_repo::get(&reader, session_id)?.is_some_and(|one| one.principal_id == by) {
            return Err(RuntimeError::SessionNotFound(session_id));
        }
        let programs = program_repo::for_session(&reader, session_id)?;
        let root = (session_repo::get(&reader, session_id)?).and_then(|one| one.root_agent_id);
        let mut out = Vec::new();
        for process in process_repo::kept_for_session(&reader, session_id, ENDED_LISTED)? {
            let Some(agent_id) = process.owner_agent_id else {
                continue;
            };
            let program = programs.iter().find(|task| {
                task.workspace_id.is_some() && task.workspace_id == process.workspace_id
            });
            let worker = match program {
                Some(task) => Some(
                    extension_repo::get_program_agent(&reader, task.integration_id)?
                        .map_or_else(|| "an agent program".to_owned(), |agent| agent.name),
                ),
                None if Some(agent_id) == root => None,
                None => match agent_repo::get_agent(&reader, agent_id)? {
                    Some(agent) if agent.lineage.parent_agent_id.is_some() => Some(
                        task_repo::get(&reader, agent.task_id)?
                            .map(|task| crate::inspect::first_words(&task.objective))
                            .unwrap_or_default(),
                    ),
                    _ => None,
                },
            };
            let held = self.supervisor.held().of_person(process.id);
            out.push(Kept {
                id: process.id,
                keeper: Keeper {
                    agent_id,
                    worker,
                    program_task: program.map(|task| task.id),
                },
                command: as_typed(&process.command),
                started_at: process.started_at,
                last_line: held.map(|held| held.last_line()).unwrap_or_default(),
                ended: End::of(&process),
            });
        }
        Ok(out)
    }

    /// What `process_id` printed from the byte `from` on, or last where none is named, `limit`
    /// bytes at the most. With nothing more than that yet it waits for more, up to `wait`, or for
    /// its end.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for one that is not `by`'s, and the store's error.
    pub async fn look(
        &self,
        by: PrincipalId,
        process_id: ProcessId,
        from: Option<u64>,
        limit: usize,
        wait: Duration,
    ) -> RuntimeResult<Looked> {
        let process = self.mine(by, process_id)?;
        let Some(held) = self.supervisor.held().of_person(process_id) else {
            return self.recorded(&process, from, limit);
        };
        if let (Some(from), false) = (from, wait.is_zero()) {
            let there = held.look(Some(from), limit);
            // Whoever is a whole look behind is not held back. Otherwise it waits for something to
            // show: the beginning of a character is nothing yet.
            if there.total.saturating_sub(there.from) < limit as u64 {
                let seen = if there.text.is_empty() {
                    there.total
                } else {
                    from
                };
                let _ = tokio::time::timeout(wait.min(MAX_WAIT), async {
                    tokio::join!(held.more_than(seen), tokio::time::sleep(NO_SOONER));
                })
                .await;
            }
        }
        // Its end is read before its last words and said with them, so that none is missed.
        let ended = self.end_of(&held, process_id);
        let look = held.look(from, limit);
        let more = look.to < look.total && !look.text.is_empty();
        let ended = ended.filter(|_| look.to == look.total);
        Ok(Looked {
            more,
            from: look.from,
            to: look.to,
            text: look.text,
            skipped: look.skipped,
            ended,
            from_record: false,
        })
    }

    /// Do `act` to `process_id`: how it ended, where it has by then.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for one that is not `by`'s, one that has ended where it
    /// was to go on, and a signal that could not be delivered; and the store's error.
    pub async fn act(
        &self,
        by: PrincipalId,
        process_id: ProcessId,
        act: Act,
    ) -> RuntimeResult<Option<End>> {
        let process = self.mine(by, process_id)?;
        let Some(held) = self.supervisor.held().of_person(process_id) else {
            return match (act, End::of(&process)) {
                (Act::Stop | Act::StopNow, Some(end)) => Ok(Some(end)),
                _ => Err(refused("it has ended")),
            };
        };
        let backend = self.supervisor.backend().as_ref();
        match act {
            Act::Stop => {
                held.stop(backend, Duration::from_millis(DEFAULT_STOP_GRACE_MS))
                    .await;
            }
            Act::StopNow => {
                held.stop_now().await;
            }
            Act::Interrupt => held
                .signal(backend, ProcessSignal::Interrupt)
                .map_err(|error| refused(&error.to_string()))?,
            Act::Reload => held
                .signal(backend, ProcessSignal::Hangup)
                .map_err(|error| refused(&error.to_string()))?,
        }
        Ok(self.end_of(&held, process_id))
    }

    /// Type `typed` to `process_id`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for one that is not `by`'s, one that has ended or whose
    /// input has, one that does not read, and more than it may be sent at once; and the store's
    /// error.
    pub async fn type_to(
        &self,
        by: PrincipalId,
        process_id: ProcessId,
        typed: Typed,
    ) -> RuntimeResult<()> {
        self.mine(by, process_id)?;
        let held = (self.supervisor.held().of_person(process_id))
            .ok_or_else(|| refused("it has ended"))?;
        if typed.text.len() > MAX_STDIN_BYTES {
            return Err(refused(&format!(
                "at most {MAX_STDIN_BYTES} bytes may be typed at once; this is {}",
                typed.text.len()
            )));
        }
        let secret = typed.secret.then(|| typed.text.trim());
        if secret.is_some_and(|secret| secret.len() < SHORTEST_SECRET) {
            return Err(refused(&format!(
                "a secret of fewer than {SHORTEST_SECRET} characters could not be taken out of what \
                 it prints: type it without hiding it"
            )));
        }
        let mut data = zeroize::Zeroizing::new(typed.text.as_bytes().to_vec());
        if typed.line {
            data.push(b'\n');
        }
        held.type_in(&data, secret.map(str::as_bytes), typed.close)
            .await
            .map_err(|error| refused(&error.to_string()))
    }

    /// `process_id`, where it is a program an agent of `by`'s keeps or kept.
    fn mine(&self, by: PrincipalId, process_id: ProcessId) -> RuntimeResult<Process> {
        let reader = self.db.reader()?;
        let mine = match process_repo::kept(&reader, process_id)? {
            Some((process, session_id)) => session_repo::get(&reader, session_id)?
                .filter(|session| session.principal_id == by)
                .map(|_| process),
            None => None,
        };
        mine.ok_or_else(|| refused("no such program of yours"))
    }

    /// How the one `held` ended, where it has.
    fn end_of(&self, held: &OfPerson, process_id: ProcessId) -> Option<End> {
        let report = held.report();
        report.status.is_terminal().then(|| End {
            status: report.status,
            exit_code: report.exit_code,
            at: self
                .db
                .reader()
                .ok()
                .and_then(|reader| process_repo::get(&reader, process_id).ok()??.ended_at),
            by_person: report.by_person,
        })
    }

    /// What is kept of `process`, which no host holds.
    fn recorded(
        &self,
        process: &Process,
        from: Option<u64>,
        limit: usize,
    ) -> RuntimeResult<Looked> {
        let mut text = String::new();
        for (name, id) in [
            ("standard output", process.stdout_artifact_id),
            ("standard error", process.stderr_artifact_id),
        ] {
            let Some(kept) = id.and_then(|id| self.stored(id)) else {
                continue;
            };
            text.push_str(&format!("--- {name} ---\n{kept}"));
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
        let total = text.len();
        let limit = limit.max(4);
        let mut begins = from.map_or_else(
            || total.saturating_sub(limit),
            |from| usize::try_from(from).unwrap_or(total).min(total),
        );
        while !text.is_char_boundary(begins) {
            begins += 1;
        }
        let mut ends = begins.saturating_add(limit).min(total);
        while !text.is_char_boundary(ends) {
            ends -= 1;
        }
        Ok(Looked {
            from: begins as u64,
            to: ends as u64,
            text: text[begins..ends].to_owned(),
            skipped: 0,
            more: ends < total,
            ended: End::of(process).filter(|_| ends == total),
            from_record: true,
        })
    }

    fn stored(&self, id: ArtifactId) -> Option<String> {
        match self.artifacts.get(id) {
            Ok(bytes) => Some(String::from_utf8_lossy(&bytes).into_owned()),
            Err(error) => {
                tracing::warn!(%error, %id, "what a program printed cannot be read");
                None
            }
        }
    }
}

fn refused(why: &str) -> RuntimeError {
    RuntimeError::Refused(why.to_owned())
}
