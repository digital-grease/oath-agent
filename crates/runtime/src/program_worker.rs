//! One agent program at work on its task.
//!
//! Each task has a worker of its own on this host while its program runs: it
//! starts the program in its sandbox, holds the conversation with it, and
//! records what comes of it. It runs beside the turn that delegated the task
//! and is no part of it, so the delegating agent goes on working, and a turn
//! waiting for the task only waits to be told that it moved.
//!
//! # A run
//!
//! What the program is told is its contract, or what it goes on from. Its
//! questions become messages to the agent that delegated it, and what that
//! agent or its person tells it goes into the turn it is in. It is asked for
//! its report before its task ends. Search allowed part way takes its
//! conversation up again in a new sandbox, with search among its tools.
//!
//! # What stops it, and what is kept
//!
//! Its time, less what it waited for answers, and what its task may use. It is
//! told first, so that it can finish, and then its task is paused: ended here,
//! with its view and its conversation kept to be taken up again. So is one
//! whose question is not answered soon, whose plan runs out, or whose host
//! stops. A program that holds no conversation cannot be taken up, and is ended
//! instead. However a task ends, what it changed is made a change set first.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use serde_json::Value;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::Instant;

use oath_core::event::{DomainEvent, ProgramPlanEntry, ProgramPlanStatus, ProgramSoFar};
use oath_core::ids::{AgentMessageId, EventId, ExtensionId, ProcessId, ProgramTaskId, SessionId};
use oath_core::program_agent::{
    ProgramAgentConfig, ProgramCost, ProgramPause, ProgramPauseReason, ProgramReport, ProgramStep,
    ProgramStepKind, ProgramTask, ProgramTaskEnding,
};
use oath_execution::background::ChannelControl;
use oath_execution::program_agent::kept::{KeptConversation, MadeFolder, NotKept};
use oath_execution::program_agent::known::{self, KnownProgram};
use oath_execution::program_agent::plan::{Plan, Used};
use oath_execution::program_agent::sign_in::{ProgramSignIn, ProgramSignInRecord};
use oath_execution::program_agent::task::{PreparedRun, ProgramRun};
use oath_execution::program_agent::tools_link::{SocketFolder, ToolsBinding};
use oath_execution::program_agent::{answer, worker as agent_file};
use oath_execution::protected::Protection;
use oath_execution::secret_paths::SecretRules;
use oath_execution::supervisor::{Elevated, Launch};
use oath_execution::{CapabilityContext, CapabilityError, ProcessSupervisor, WorkspaceAccess};
use oath_extensions::acp::{
    AcpClient, AcpError, Block, ClientOffers, Opened, PermissionAsked, Question, Setting, Step,
    Stopped, TerminalAnswer, TerminalAsked, ToolServer, TurnUsage, Update, Worker as AcpWorker,
};
use oath_extensions::mcp::server::serve;

use crate::config::ProgramAgentsConfig;
use crate::error::{RuntimeError, RuntimeResult};
use crate::program_calls::{AWait, Heard, ProgramCalls, Reported, Telling};
use crate::program_tasks::{Credentials, Ending, Programs, Unsaid, cut_bytes, screened};

/// How long things are waited for as a program works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramTiming {
    /// How long before its time runs out it is told to finish.
    pub wrap_up: Duration,
    /// How long it is given to finish once it has used what it may.
    pub grace: Duration,
    /// How long its question is waited on with it running.
    pub patience: Duration,
    /// How often its plan is looked at while a share of it is its limit.
    pub looks: Duration,
    /// How many times as fast as it passes a task's time is counted: once, in
    /// a host. A test counts it faster, since the least a task is given is a
    /// minute.
    pub counted: u32,
}

impl Default for ProgramTiming {
    /// **Provisional**: two minutes to finish, in which one was seen to report
    /// and end within seconds; ten minutes for an answer, past which whoever
    /// answers has gone away and a program kept for them holds some two
    /// hundred megabytes; and a look at the plan every two minutes, each a
    /// sandbox of three seconds.
    fn default() -> Self {
        Self {
            wrap_up: Duration::from_secs(120),
            grace: Duration::from_secs(120),
            patience: Duration::from_secs(600),
            looks: Duration::from_secs(120),
            counted: 1,
        }
    }
}

/// How long the program has to end by itself once its conversation is closed,
/// and to leave a turn it is told to stop. **Provisional**: it saves as it
/// goes, and was seen to end within a second.
const LETTING_GO: Duration = Duration::from_secs(10);

/// The most times it is told to go on after a turn its model could not finish
/// in one. **Provisional**.
const MOST_GOING_ON: u32 = 8;

/// The most of a step's words, or a plan's entry's, kept.
const MAX_TITLE: usize = ProgramStep::MAX_TITLE_BYTES;

/// What it is told when it ended its turn with no report.
const NO_REPORT: &str = "You ended without giving your result. If your task is done, give it now \
with the `report` tool of the server `oath`; if it is not, go on.";

const TIME_IS_SHORT: &str = "Your time on this task is nearly over. Stop starting new work: leave \
the files as you mean them to be, and give your result now with the `report` tool, saying what is \
left.";

const USED_UP: &str = "You have used what this task may use. Stop starting new work: leave the \
files as you mean them to be, and give your result now with the `report` tool, saying what is left.";

/// What it is told when it is taken up after a host stopped.
pub(crate) const HOST_STOPPED: &str = "You were stopped part way, and /workspace is as you left \
it. Commands you had started have ended. Go on with your task from where you were.";

/// What it is told when it is taken up and nobody answered what it asked.
pub(crate) const NO_ANSWER: &str = "Nobody can answer what you asked. Choose what fits your task \
best, say in your report what you chose and why, and go on from where you were.";

/// What it is told when it has more to go on with and nothing else to say.
pub(crate) const GO_ON: &str = "Go on with your task from where you were.";

/// What a worker is told. What its program is told is on the ledger, and read
/// from there ([`Programs::unsaid`]), so that words are neither lost with a
/// worker that ends as they come nor with its host.
#[derive(Debug)]
pub(crate) enum Told {
    /// Its program was told something.
    Words,
    /// What its task goes on with was changed; it is read again, and this is
    /// answered once it was. A worker that is letting go never answers.
    Extended(oneshot::Sender<()>),
    /// Its task is cancelled, and why.
    Cancel(String),
    /// Its task is paused.
    Pause(ProgramPauseReason),
}

/// The programs at work here, each by its task.
#[derive(Debug, Default)]
pub(crate) struct AtWork {
    running: Mutex<HashMap<ProgramTaskId, Running>>,
    /// How many tasks of one program run at once, by its configured number.
    slots: Mutex<HashMap<ExtensionId, (u32, Arc<Semaphore>)>>,
    /// Held by whoever sets one to work, from finding that it is not.
    taking: tokio::sync::Mutex<()>,
}

/// One of them.
#[derive(Debug)]
struct Running {
    session_id: SessionId,
    /// Since when.
    since: oath_core::Timestamp,
    inbox: mpsc::UnboundedSender<Told>,
    asking: Asking,
    handle: tokio::task::JoinHandle<()>,
    over: tokio::sync::watch::Receiver<bool>,
}

/// The questions a program waits on now, by the messages they are, so that an
/// answer that does not fit one is sent back before it is recorded.
type Asking = Arc<Mutex<Vec<(AgentMessageId, Question)>>>;

fn lock<T>(held: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Drop for AtWork {
    /// The host is gone, and nobody is left to record what they do: each task
    /// is found where it was when a host next starts.
    fn drop(&mut self) {
        for running in lock(&self.running).values() {
            running.handle.abort();
        }
    }
}

impl AtWork {
    /// To be held from finding that a task has no worker until it has one.
    pub(crate) async fn taking(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.taking.lock().await
    }

    /// Set `worker` to work.
    pub(crate) fn start(self: &Arc<Self>, worker: Worker) {
        let (inbox, told) = mpsc::unbounded_channel();
        let id = worker.given.id;
        let session_id = worker.given.session_id;
        let asking = Arc::clone(&worker.asking);
        let programs = worker.programs.clone();
        let since = programs.clock.now();
        let (done, over) = tokio::sync::watch::channel(false);
        let here: Weak<Self> = Arc::downgrade(self);
        let mut running = lock(&self.running);
        let handle = tokio::spawn(async move {
            worker.work(told).await;
            if let Some(here) = here.upgrade() {
                lock(&here.running).remove(&id);
            }
            let _ = done.send(true);
            programs.tell_moved();
        });
        running.insert(
            id,
            Running {
                session_id,
                since,
                inbox,
                asking,
                handle,
                over,
            },
        );
    }

    /// The slots of the program `id`, `most` at once.
    pub(crate) fn slots(&self, id: ExtensionId, most: u32) -> Arc<Semaphore> {
        let mut slots = lock(&self.slots);
        let held = slots
            .entry(id)
            .or_insert_with(|| (most, Arc::new(Semaphore::new(most as usize))));
        // One configured anew has its new number from here on.
        if held.0 != most {
            *held = (most, Arc::new(Semaphore::new(most as usize)));
        }
        Arc::clone(&held.1)
    }

    /// Whether the task `id` has a worker here.
    pub(crate) fn has(&self, id: ProgramTaskId) -> bool {
        lock(&self.running).contains_key(&id)
    }

    /// Tell the worker of `id` something; whether it has one.
    pub(crate) fn tell(&self, id: ProgramTaskId, told: Told) -> bool {
        lock(&self.running)
            .get(&id)
            .is_some_and(|running| running.inbox.send(told).is_ok())
    }

    /// Why `words` do not answer the question `question` of `id`'s, where it
    /// waits on it now and they do not.
    pub(crate) fn misfit(
        &self,
        id: ProgramTaskId,
        question: AgentMessageId,
        words: &str,
    ) -> Option<String> {
        let running = lock(&self.running);
        let asking = lock(&running.get(&id)?.asking);
        asking
            .iter()
            .find(|(asked, _)| *asked == question)
            .and_then(|(_, form)| form.fill(words).err())
    }

    /// Since when the task `id` has a worker here, where it has one.
    pub(crate) fn since(&self, id: ProgramTaskId) -> Option<oath_core::Timestamp> {
        lock(&self.running).get(&id).map(|running| running.since)
    }

    /// Tell each worker of `session_id` something, and go on.
    pub(crate) fn tell_of(&self, session_id: SessionId, told: impl Fn() -> Told) {
        for running in lock(&self.running).values() {
            if running.session_id == session_id {
                let _ = running.inbox.send(told());
            }
        }
    }

    /// Hears when the worker of `id` is done, where it has one.
    pub(crate) fn over(&self, id: ProgramTaskId) -> Option<tokio::sync::watch::Receiver<bool>> {
        lock(&self.running)
            .get(&id)
            .map(|running| running.over.clone())
    }

    /// Tell every worker `of` picks something, and wait until each is done, for
    /// at most `wait`.
    pub(crate) async fn tell_all(
        &self,
        of: impl Fn(ProgramTaskId, SessionId) -> bool,
        told: impl Fn() -> Told,
        wait: Duration,
    ) {
        let waiting: Vec<_> = lock(&self.running)
            .iter()
            .filter(|(id, running)| of(**id, running.session_id))
            .map(|(_, running)| {
                let _ = running.inbox.send(told());
                running.over.clone()
            })
            .collect();
        let all = async {
            for mut over in waiting {
                let _ = over.wait_for(|over| *over).await;
            }
        };
        if tokio::time::timeout(wait, all).await.is_err() {
            tracing::warn!("an agent program did not stop in time");
        }
    }
}

/// What the worker hears from the program, by its protocol, its tools and its
/// plan.
enum FromProgram {
    /// It said something, or a step went on.
    Update(Update, Option<Step>),
    /// It asks something and waits.
    Asked(Question, oneshot::Sender<Option<Value>>),
    /// A step it asked permission for was refused.
    Refused,
    /// It gave its report.
    Reported(Box<Reported>),
    /// Its person let it search.
    MaySearch,
    /// Its plan, looked at.
    Plan(Option<Plan>),
}

/// What hears a program's report and its person's word on searching, for the
/// worker. A report is recorded before the program is told it was taken, so it
/// outlives a host that stops at once after.
#[derive(Debug, Clone)]
pub(crate) struct Ear {
    to: mpsc::UnboundedSender<FromProgram>,
    programs: Programs,
    given: ProgramTask,
}

/// The two ends of what the worker hears.
pub(crate) struct Hearing {
    pub(crate) ear: Ear,
    from: mpsc::UnboundedReceiver<FromProgram>,
}

impl Hearing {
    /// Both, for the task `given`.
    pub(crate) fn new(programs: &Programs, given: &ProgramTask) -> Self {
        let (to, from) = mpsc::unbounded_channel();
        Self {
            ear: Ear {
                to,
                programs: programs.clone(),
                given: given.clone(),
            },
            from,
        }
    }
}

impl Heard for Ear {
    fn reported(&self, report: Reported) -> RuntimeResult<()> {
        self.programs.reported(&self.given, &report)?;
        let _ = self.to.send(FromProgram::Reported(Box::new(report)));
        Ok(())
    }

    fn may_search(&self) {
        let _ = self.to.send(FromProgram::MaySearch);
    }

    fn tells(&self, telling: Telling) -> Result<(), String> {
        self.programs.told_us(&self.given, telling)
    }
}

/// What the worker answers the program's protocol with.
struct Side {
    to: mpsc::UnboundedSender<FromProgram>,
    may: May,
    /// The terminals it was offered, where it was.
    terminals: Option<crate::program_terminal::Terminals>,
    /// This host's tools for its task.
    calls: ProgramCalls,
}

/// What a program's steps are judged by.
#[derive(Debug, Clone, Default)]
struct May {
    /// Whether its task changes files.
    writes: bool,
    /// For a program its person gives the command of, whether it may run
    /// commands. One this host knows runs none itself.
    own: Option<bool>,
    /// Where its sign-in is in its sandbox, which no step of its touches.
    sign_in: Vec<String>,
}

impl May {
    /// What a program configured as `config`, started from `sign_in`, may do.
    fn of(config: &ProgramAgentConfig, sign_in: Option<&ProgramSignIn>, writes: bool) -> Self {
        let home = oath_execution::sandbox::HOME_TARGET;
        // What was kept is what is there, whether or not anybody names it.
        let files = sign_in.into_iter().flat_map(ProgramSignIn::files);
        Self {
            writes,
            own: known::known(config.program)
                .is_none()
                .then_some(config.commands),
            sign_in: std::iter::once(oath_execution::program_agent::start::TARGET.to_owned())
                .chain(files.map(|file| format!("{home}/{file}")))
                .collect(),
        }
    }
}

/// The place in its sandbox that a program names as `path`: from the folder it
/// works in where that is not absolute, and with no `.` or `..` in it.
fn placed(path: &str) -> String {
    let path = path.strip_prefix("file://").unwrap_or(path);
    let whole = match path.strip_prefix("~/") {
        Some(below) => format!("{}/{below}", oath_execution::sandbox::HOME_TARGET),
        None if path == "~" => oath_execution::sandbox::HOME_TARGET.to_owned(),
        None if path.starts_with('/') => path.to_owned(),
        None => format!("{}/{path}", oath_execution::sandbox::WORKSPACE_TARGET),
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in whole.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Whether a program may take a step it asks permission for: reading its view,
/// and changing it where its task does. What its sandbox shows is what bounds
/// either; everything else a program this host knows could ask for is the
/// host's to do for it, and is refused.
///
/// One its person gives the command of has tools this host knows nothing of,
/// this host's own among those it asks about, which are authorized as they are
/// called: so it may take any step but one that runs a command where its person
/// lets it run none, changes a file where its task changes none or outside its
/// view, or touches its sign-in.
fn may(asked: &PermissionAsked, may: &May) -> bool {
    // Everything is below the root, whose name ends where theirs begins.
    let below = |path: &str, folder: &str| {
        path.strip_prefix(folder)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || folder == "/")
    };
    let in_view = |path: &String| below(path, oath_execution::sandbox::WORKSPACE_TARGET);
    // A path only its arguments name is judged as one it touches.
    let named: Vec<String> = asked
        .input
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| {
            let name = name.to_ascii_lowercase();
            name.contains("path") || name.contains("file") || name.contains("dir")
        })
        .filter_map(|(_, value)| value.as_str())
        .map(str::to_owned)
        .collect();
    // Each as the place it names, however it is written.
    let paths: Vec<String> = asked
        .paths
        .iter()
        .chain(&named)
        .map(|p| placed(p))
        .collect();
    let writes = may.writes;
    if let Some(commands) = may.own {
        // One of its files, or a folder one of them is in.
        let of_the_sign_in = |path: &String| {
            may.sign_in
                .iter()
                .any(|kept| below(path, kept) || below(kept, path))
        };
        return !paths.iter().any(of_the_sign_in)
            && match asked.step.kind {
                Some(ProgramStepKind::Execute) => commands,
                Some(ProgramStepKind::Edit | ProgramStepKind::Delete | ProgramStepKind::Move) => {
                    writes && paths.iter().all(&in_view)
                }
                _ => true,
            };
    }
    let allowed = match asked.step.kind {
        Some(ProgramStepKind::Read | ProgramStepKind::Search) => true,
        Some(ProgramStepKind::Edit | ProgramStepKind::Delete | ProgramStepKind::Move) => writes,
        _ => false,
    };
    allowed && !paths.is_empty() && paths.iter().all(in_view)
}

#[async_trait]
impl AcpWorker for Side {
    fn told(&self, update: Update, step: Option<Step>) {
        let _ = self.to.send(FromProgram::Update(update, step));
    }

    async fn asked(&self, question: Question) -> Option<Value> {
        let (reply, answered) = oneshot::channel();
        self.to.send(FromProgram::Asked(question, reply)).ok()?;
        answered.await.ok().flatten()
    }

    async fn permits(&self, asked: PermissionAsked) -> bool {
        let mut permitted = may(&asked, &self.may);
        // Looking on the web is its person's to allow, whoever's tool does it.
        if permitted && self.may.own.is_some() && asked.step.kind == Some(ProgramStepKind::Fetch) {
            let why = asked
                .step
                .title
                .as_deref()
                .unwrap_or("something it did not name");
            permitted = self.calls.may_look(why).await;
        }
        if !permitted {
            let _ = self.to.send(FromProgram::Refused);
        }
        permitted
    }

    fn has_terminals(&self) -> bool {
        self.terminals.is_some()
    }

    async fn terminal(&self, asked: TerminalAsked) -> Result<TerminalAnswer, String> {
        match &self.terminals {
            Some(terminals) => terminals.answer(asked).await,
            None => Err("this client offers no terminal".to_owned()),
        }
    }
}

/// What a program is told first.
#[derive(Debug, Clone)]
pub(crate) enum First {
    /// Its contract, with what is shown beside it.
    Contract(Vec<Block>),
    /// What it goes on from.
    GoOn(String),
}

/// Where a task keeps what outlives a run.
#[derive(Debug, Clone)]
pub(crate) struct Places {
    /// Its conversation's folder.
    pub(crate) conversation: PathBuf,
    /// A folder of this host's own for what one run leaves behind.
    pub(crate) work: PathBuf,
    /// The file its program's models are remembered in.
    pub(crate) offers: PathBuf,
}

/// One program, set to work on one task.
pub(crate) struct Worker {
    pub(crate) programs: Programs,
    pub(crate) supervisor: Arc<ProcessSupervisor>,
    pub(crate) host: ProgramAgentsConfig,
    pub(crate) config: ProgramAgentConfig,
    /// Where the credentials its configuration names are read.
    pub(crate) process_secrets: Arc<dyn oath_execution::process_secrets::ProcessSecrets>,
    /// Its configured name.
    pub(crate) name: String,
    pub(crate) calls: ProgramCalls,
    pub(crate) hearing: Hearing,
    pub(crate) given: ProgramTask,
    /// Whose authority its process runs under.
    pub(crate) context: CapabilityContext,
    pub(crate) view: PathBuf,
    pub(crate) places: Places,
    /// Whether its person trusts the project.
    pub(crate) trusted: bool,
    pub(crate) secrets: Arc<SecretRules>,
    pub(crate) protection: Protection,
    /// The handed skills' files, for a program that finds them itself.
    pub(crate) skills: Vec<(String, Vec<u8>)>,
    /// Whether it may search the web.
    pub(crate) search: bool,
    pub(crate) slots: Arc<Semaphore>,
    /// When it is taken up, where its task waits for its plan to return.
    pub(crate) not_before: Option<oath_core::Timestamp>,
    /// The conversation it takes up, if it does.
    pub(crate) conversation: Option<String>,
    /// The model its maker used, whose family a verifier's is not to be.
    pub(crate) other_than: Option<String>,
    pub(crate) first: First,
    pub(crate) asking: Asking,
}

/// What a task used past its plan, of the tokens it used in all: every one since
/// its plan was last seen with something left, since when it ran out in between
/// nobody says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PastPlan {
    /// While it was out before.
    before: u64,
    /// What it had used in all when its plan was last seen with something left.
    within: u64,
    out: bool,
}

impl PastPlan {
    /// Its plan was looked at, `out` or not, `used` tokens in.
    fn look(&mut self, out: bool, used: u64) {
        if !out {
            self.before = self.past(used);
            self.within = used;
        }
        self.out = out;
    }

    /// How many it has used past it, `used` tokens in.
    fn past(&self, used: u64) -> u64 {
        let now = if self.out {
            used.saturating_sub(self.within)
        } else {
            0
        };
        self.before.saturating_add(now)
    }
}

/// What a task came to so far, over every run here.
#[derive(Default)]
struct SoFar {
    /// How long it worked before this run.
    worked: Duration,
    /// What it used before this turn.
    used: ProgramReport,
    /// What its plan showed since this worker began.
    plan: Used,
    /// The share of its plan it had used before that, in tenths of a percent.
    plan_before: u32,
    /// What it used past it.
    past: PastPlan,
    /// What it last said its conversation cost.
    cost_said: Option<ProgramCost>,
    report: Option<Reported>,
    /// The last it said, whole.
    said: String,
    made: Vec<(String, oath_core::ids::ArtifactId)>,
    /// Whether it was taken up again after ending by itself.
    fell: bool,
    /// Whether it has said nothing since, so that what it said before is not
    /// taken for its result.
    silent_since: bool,
}

impl SoFar {
    /// Take one more look at its plan, for a task on `model`.
    fn look_at(&mut self, plan: &Plan, model: Option<&str>) {
        self.plan.look(plan, model);
        // Added to what earlier workers saw, whichever window each saw most of:
        // never less than it used of any one.
        if let Some(now) = self.plan.permille() {
            self.used.plan_permille = Some(self.plan_before.saturating_add(now));
        }
    }

    /// What it says its conversation cost, by a count that starts again
    /// whenever the program does or goes on, as the program likes.
    fn costs(&mut self, said: ProgramCost) {
        let before = self.cost_said.replace(said);
        let more = match before {
            Some(before) if before.currency == said.currency && said.micros >= before.micros => {
                said.micros - before.micros
            }
            // Its count began anew, or this is the first of it since this
            // worker began.
            _ => match self.used.cost {
                Some(held) if before.is_none() && said.micros >= held.micros => {
                    said.micros - held.micros
                }
                _ => said.micros,
            },
        };
        self.used.cost = Some(ProgramCost {
            micros: self
                .used
                .cost
                .filter(|held| held.currency == said.currency)
                .map_or(0, |held| held.micros)
                .saturating_add(more),
            currency: said.currency,
        });
    }
}

/// What is to become of a task once a run is over.
enum Next {
    /// Taken up again at once, told this.
    Again(String),
    /// Over.
    Done(Outcome),
}

/// What became of a task.
enum Outcome {
    Ended(Box<Ending>),
    Paused {
        reason: ProgramPauseReason,
        until: Option<oath_core::Timestamp>,
    },
    /// Left as it is recorded: it never started, and its host is stopping.
    Left,
}

impl Outcome {
    fn failed(why: impl Into<String>) -> Self {
        Self::ended(Ending::plain(ProgramTaskEnding::Failed, why))
    }

    fn ended(ending: Ending) -> Self {
        Self::Ended(Box::new(ending))
    }

    fn cancelled(why: &str) -> Self {
        Self::ended(Ending::plain(ProgramTaskEnding::Cancelled, why))
    }
}

/// An open conversation with a program that runs.
struct Talking {
    client: Arc<AcpClient>,
    control: Arc<ChannelControl>,
    abilities: oath_extensions::acp::Abilities,
    conversation: String,
    /// The start of this run.
    started: EventId,
    /// The title of the model it uses, by which its plan names it.
    model: Option<String>,
    /// Held while it runs: what it was started from, and its tools' server.
    held: HeldForRun,
}

struct HeldForRun {
    _prepared: PreparedRun,
    _socket: SocketFolder,
    server: ToolsServer,
}

/// The server of a run's tools, at its socket.
struct ToolsServer {
    stop: tokio::sync::watch::Sender<bool>,
    serving: tokio::task::JoinHandle<()>,
}

impl ToolsServer {
    fn of(listener: tokio::net::UnixListener, calls: ProgramCalls) -> Self {
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let serving = tokio::spawn(async move {
            // Each connection its own, all of them ended with this.
            let mut open = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => stream,
                        Err(_) => break,
                    },
                    _ = stopped.wait_for(|stop| *stop) => break,
                };
                while open.try_join_next().is_some() {}
                let (from, to) = stream.into_split();
                let calls = Arc::new(calls.clone());
                open.spawn(async move {
                    if let Err(error) = serve(from, to, calls).await {
                        tracing::debug!(%error, "a program's connection to its tools ended");
                    }
                });
            }
            while open.join_next().await.is_some() {}
        });
        Self { stop, serving }
    }

    /// Take no more connections, and wait until those there are over: once the
    /// program has ended, so are they, each call they made recorded.
    async fn finish(&mut self) {
        let _ = self.stop.send(true);
        if tokio::time::timeout(LETTING_GO, &mut self.serving)
            .await
            .is_err()
        {
            tracing::warn!("a program's calls did not end with it");
        }
    }
}

impl Drop for ToolsServer {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

/// One question the program waits on.
struct Waiting {
    id: AgentMessageId,
    question: Question,
    reply: oneshot::Sender<Option<Value>>,
    since: Instant,
    _wait: AWait,
}

impl Worker {
    /// Work until the task is over or paused, and record which.
    async fn work(mut self, mut inbox: mpsc::UnboundedReceiver<Told>) {
        let mut so_far = SoFar {
            worked: Duration::from_millis(self.given.worked_ms),
            used: self.given.report.clone().unwrap_or_default(),
            ..SoFar::default()
        };
        so_far.plan_before = so_far.used.plan_permille.unwrap_or(0);
        so_far.past.before = so_far.used.past_plan_tokens.unwrap_or(0);
        so_far.past.within = so_far.used.tokens();
        let outcome = self.through(&mut inbox, &mut so_far).await;
        // Nothing of its may still write in its view as that is read.
        self.supervisor.shutdown_of(self.calls.starter()).await;
        self.calls.end_browser(&self.context).await;
        if let Err(error) = self.record(outcome, so_far) {
            tracing::error!(%error, task = %self.given.id, "what became of a program's task could not be recorded");
        }
    }

    /// Record what became of the task.
    fn record(&self, outcome: Outcome, so_far: SoFar) -> RuntimeResult<()> {
        let worked_ms = u64::try_from(so_far.worked.as_millis()).unwrap_or(u64::MAX);
        match outcome {
            Outcome::Left => Ok(()),
            Outcome::Paused { reason, until } => {
                let pause = ProgramPause {
                    reason,
                    at: self.programs.clock.now(),
                    until,
                    goes_on: None,
                };
                let current = self.programs.task(self.given.id)?;
                // One with no conversation to take up is over: its work is
                // kept as a change set, and nothing goes on from it.
                if current.conversation_id.is_none()
                    || known::Conversations::of(&self.config).is_none()
                {
                    return self
                        .programs
                        .end(
                            &self.given,
                            Ending {
                                worked_ms,
                                used: so_far.used,
                                said: so_far.said,
                                ..Ending::plain(
                                    if reason == ProgramPauseReason::OutOfTime {
                                        ProgramTaskEnding::OutOfTime
                                    } else {
                                        ProgramTaskEnding::Lost
                                    },
                                    if reason == ProgramPauseReason::OutOfTime {
                                        "its time ran out, and it holds no conversation to take up"
                                    } else {
                                        "it was stopped, and holds no conversation to take up"
                                    },
                                )
                            },
                            None,
                        )
                        .map(|_| ());
                }
                self.programs
                    .paused(&self.given, pause, worked_ms, &so_far.used, None)
            }
            Outcome::Ended(ending) => {
                let ending = Ending {
                    report: so_far.report,
                    said: so_far.said,
                    made: so_far.made,
                    worked_ms,
                    used: so_far.used,
                    ..*ending
                };
                self.programs.end(&self.given, ending, None).map(|_| ())
            }
        }
    }

    /// Run the program, as often as it takes, until the task is over.
    async fn through(
        &mut self,
        inbox: &mut mpsc::UnboundedReceiver<Told>,
        so_far: &mut SoFar,
    ) -> Outcome {
        if let Some(until) = self.not_before.take()
            && let Some(outcome) = self.wait_until(until, inbox).await
        {
            return outcome;
        }
        let slots = Arc::clone(&self.slots);
        let _slot = loop {
            tokio::select! {
                biased;
                told = inbox.recv() => match told {
                    None => return Outcome::Left,
                    Some(Told::Cancel(why)) => return Outcome::cancelled(&why),
                    // What waits its turn has nothing running to pause: one
                    // taken up is paused as it was, one never started is left
                    // to be started.
                    Some(Told::Pause(reason)) => {
                        return if self.conversation.is_some() && self.given.runs > 0 {
                            Outcome::Paused { reason, until: None }
                        } else {
                            Outcome::Left
                        };
                    }
                    Some(Told::Extended(heard)) => {
                        self.look_again();
                        let _ = heard.send(());
                    }
                    // Said when it starts.
                    Some(Told::Words) => {}
                },
                slot = slots.acquire() => match slot {
                    Ok(slot) => break slot,
                    Err(_) => return Outcome::Left,
                },
            }
        };
        if !self.config.program.converses() {
            return self.run_once(inbox, so_far).await;
        }
        loop {
            match self.run(inbox, so_far).await {
                Next::Done(outcome) => return outcome,
                Next::Again(words) => {
                    self.first = First::GoOn(words);
                    match self.programs.task(self.given.id) {
                        Ok(now) => {
                            self.conversation = now
                                .conversation_id
                                .clone()
                                .or_else(|| self.conversation.clone());
                            self.given = now;
                        }
                        Err(error) => return Outcome::failed(format!("its host failed: {error}")),
                    }
                }
            }
        }
    }

    /// Read its task again, which someone changed.
    fn look_again(&mut self) {
        match self.programs.task(self.given.id) {
            Ok(now) => self.given = now,
            Err(error) => tracing::warn!(%error, "a program's task could not be read again"),
        }
    }

    /// Wait until `until`, when its plan returns, holding nothing: what came of
    /// the task instead, if anything did. It is read by the clock on the wall,
    /// since a host may sleep in between.
    async fn wait_until(
        &mut self,
        until: oath_core::Timestamp,
        inbox: &mut mpsc::UnboundedReceiver<Told>,
    ) -> Option<Outcome> {
        loop {
            let left = until.unix_nanos() - self.programs.clock.now().unix_nanos();
            let Ok(left) = u64::try_from(left) else {
                return None;
            };
            let step = Duration::from_nanos(left).min(WALL_LOOK);
            tokio::select! {
                biased;
                told = inbox.recv() => match told {
                    None | Some(Told::Pause(_)) => return Some(Outcome::Left),
                    Some(Told::Cancel(why)) => return Some(Outcome::cancelled(&why)),
                    Some(Told::Words) => {}
                    // Told to go on now, with another model or on a word.
                    Some(Told::Extended(heard)) => {
                        self.look_again();
                        let _ = heard.send(());
                        if !self.given.pause.is_some_and(goes_on_later) {
                            return None;
                        }
                    }
                },
                () = tokio::time::sleep(step) => if left == 0 {
                    return None;
                },
            }
        }
    }

    /// The person's sign-in to the program, where it has one of its own.
    fn sign_in(&self) -> Result<Option<ProgramSignIn>, String> {
        if known::Way::of(&self.config).is_none() {
            return Ok(None);
        }
        let signed_out = || {
            format!(
                "{} is not signed in: its person signs in with `oath agents sign-in {}`",
                self.name, self.name
            )
        };
        let record: ProgramSignInRecord = self
            .host
            .sign_ins
            .read(&self.name)
            .map_err(|error| format!("{}'s sign-in could not be read: {error}", self.name))?
            .ok_or_else(signed_out)?;
        self.host
            .sign_ins
            .read_tokens(&record)
            .map(Some)
            .map_err(|error| match error {
                oath_execution::account::StoreError::SignedOut(_) => signed_out(),
                other => format!("{}'s sign-in could not be read: {other}", self.name),
            })
    }

    /// The credentials its configuration names for it, each a stand-in made for
    /// the process `process_id` alone, which holds the use of them from here to
    /// its end.
    fn credentials(&self, process_id: ProcessId) -> Result<Credentials, String> {
        self.programs.credentials(
            &self.given,
            &self.name,
            process_id,
            &self.config.env,
            self.process_secrets.as_ref(),
        )
    }

    /// What its sandbox is started with, and the server of its tools.
    async fn prepare(
        &self,
        sign_in: Option<&ProgramSignIn>,
        kept: Option<&KeptConversation>,
        made: Option<&MadeFolder>,
        task: &str,
    ) -> Result<(PreparedRun, SocketFolder, ToolsServer), String> {
        let host = |error: std::io::Error| format!("this host could not start it: {error}");
        let folder = SocketFolder::new(&self.host.runtime).map_err(host)?;
        let socket = folder.socket();
        let listener = folder.listen().map_err(host)?;
        let server = ToolsServer::of(listener, self.calls.clone());
        let tools = ToolsBinding {
            socket,
            link: self.host.tools.clone(),
        };
        // Reading words and writing what it is started from: a few files, on
        // this thread, as a child's launch is prepared.
        let prepared = ProgramRun {
            config: &self.config,
            home: self.host.home.as_deref(),
            sign_in,
            task,
            view: &self.view,
            role: self.given.role,
            trusted: self.trusted,
            search: self.search,
            kept,
            made,
            skills: &self.skills,
            tools: Some(&tools),
            secrets: &self.secrets,
            runtime: Some(&self.host.runtime),
        }
        .prepare();
        let mut prepared = prepared.map_err(|error| error.to_string())?;
        // Where each machine of its person's own network is as it starts: it
        // reaches them there and nowhere else until it is started again.
        if !prepared.local_network.is_empty() {
            let own = self
                .supervisor
                .own_network()
                .ok_or("this host runs no egress gateway, which `local_network` needs")?;
            prepared.local_network = own.found(&prepared.local_network).await?;
        }
        Ok((prepared, folder, server))
    }

    /// The launch of `prepared` as `process_id`.
    fn launch<'a>(
        &'a self,
        prepared: &PreparedRun,
        process_id: ProcessId,
        timeout: Duration,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
        credentials: Credentials,
        mark: &'a mut StartMark,
    ) -> Launch<'a> {
        let mut destinations = prepared.destinations.clone();
        for destination in credentials.destinations {
            if !destinations.contains(&destination) {
                destinations.push(destination);
            }
        }
        Launch {
            context: &self.context,
            access: if self.given.writes() {
                WorkspaceAccess::ReadWrite
            } else {
                WorkspaceAccess::ReadOnly
            },
            workspace_root: &self.view,
            cwd: oath_execution::sandbox::WORKSPACE_TARGET.to_owned(),
            command: prepared.command.clone(),
            timeout,
            cancel,
            python_runtime: None,
            extensions: prepared.mounts.clone(),
            dispatch: Some(mark),
            protection: self.protection.clone(),
            elevated: Elevated {
                process_id: Some(process_id),
                destinations,
                local_network: prepared.local_network.clone(),
                secrets: credentials.secrets,
                stand_ins: credentials.stand_ins,
                tools: prepared.tools.clone(),
                ..Elevated::none()
            },
        }
    }

    /// Ask the program what is left of its plan, in a sandbox of its own.
    fn look_at_plan(&self) {
        let Some(known) = known::known(self.config.program) else {
            return;
        };
        let to = self.hearing.ear.to.clone();
        let look = self.plan_look(known);
        tokio::spawn(async move {
            let _ = to.send(FromProgram::Plan(look.await));
        });
    }

    /// The same, answered here.
    fn plan_look(
        &self,
        known: &'static KnownProgram,
    ) -> impl std::future::Future<Output = Option<Plan>> + Send + 'static {
        let supervisor = Arc::clone(&self.supervisor);
        let runtime = self.host.runtime.clone();
        let config = self.config.clone();
        let home = self.host.home.clone();
        let sign_in = self.sign_in();
        async move {
            let sign_in = sign_in.ok()??;
            let file = known.find(&config, home.as_deref()).ok()?;
            let destinations = known::destinations(&config, false).ok()?;
            let answered = supervisor
                .outside(Some(&runtime))?
                .ask(
                    &known::Program::known(known, &file, destinations),
                    known.usage,
                    Some(&sign_in),
                )
                .await;
            match answered {
                Ok(answer) => Plan::read(&answer.stdout),
                Err(error) => {
                    tracing::debug!(%error, "a program's plan could not be read");
                    None
                }
            }
        }
    }
}

/// What a program that is only starting was told that stops it.
enum ToldToStop {
    Cancelled(String),
    Paused(ProgramPauseReason),
}

impl ToldToStop {
    /// What its task comes to, `begun` or not.
    fn outcome(self, begun: bool) -> Outcome {
        match self {
            Self::Cancelled(why) => Outcome::cancelled(&why),
            Self::Paused(reason) if begun => Outcome::Paused {
                reason,
                until: None,
            },
            // Left as it is recorded, to be started later.
            Self::Paused(_) => Outcome::Left,
        }
    }
}

/// Wait until a program that is only starting is told to stop. Whatever else it
/// is told is read again once it has begun.
async fn told_to_stop(inbox: &mut mpsc::UnboundedReceiver<Told>) -> ToldToStop {
    loop {
        match inbox.recv().await {
            None => return ToldToStop::Paused(ProgramPauseReason::HostStopped),
            Some(Told::Cancel(why)) => return ToldToStop::Cancelled(why),
            Some(Told::Pause(reason)) => return ToldToStop::Paused(reason),
            Some(Told::Extended(heard)) => {
                let _ = heard.send(());
            }
            Some(Told::Words) => {}
        }
    }
}

/// Records a program's start once its process is registered and before it runs.
struct StartMark {
    programs: Programs,
    given: ProgramTask,
    process_id: ProcessId,
    calls: ProgramCalls,
    started: Option<EventId>,
    failure: Option<RuntimeError>,
}

impl oath_execution::DispatchMark for StartMark {
    fn dispatched(
        &mut self,
        _files: Vec<oath_core::event::DispatchedFile>,
    ) -> oath_execution::CapabilityResult<()> {
        if self.started.is_some() {
            return Ok(());
        }
        match self.programs.started(&self.given, self.process_id) {
            Ok(event) => {
                self.calls.began(event);
                self.started = Some(event);
                Ok(())
            }
            Err(error) => {
                let why = CapabilityError::ProcessFailed {
                    detail: "its start could not be recorded, so it was not started".to_owned(),
                };
                self.failure = Some(error);
                Err(why)
            }
        }
    }
}

/// The setting of `category`, if the program has one.
fn setting<'a>(settings: &'a [Setting], category: &str) -> Option<&'a Setting> {
    settings.iter().find(|s| s.category == category)
}

/// The value of the option of `setting` that `asked` names, by its value or
/// its title.
fn option_named<'a>(setting: &'a Setting, asked: &str) -> Option<&'a str> {
    let asked = asked.trim();
    setting
        .options
        .iter()
        .find(|(value, title)| {
            value.eq_ignore_ascii_case(asked) || title.eq_ignore_ascii_case(asked)
        })
        .map(|(value, _)| value.as_str())
}

/// The model and the effort `asked` names: a program's own list may name them
/// in one word, `<model>-<effort>`, where its conversation has a setting for
/// each.
fn model_and_effort<'a>(
    models: &'a Setting,
    efforts: Option<&'a Setting>,
    asked: &str,
) -> Option<(&'a str, Option<&'a str>)> {
    if let Some(model) = option_named(models, asked) {
        return Some((model, None));
    }
    let (model, effort) = asked.rsplit_once('-')?;
    Some((
        option_named(models, model)?,
        Some(option_named(efforts?, effort)?),
    ))
}

/// Whose model `name` is, as far as its name tells: what comes before its
/// first digit or dash.
pub(crate) fn family(name: &str) -> String {
    name.trim()
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or_default()
        .to_owned()
}

impl Worker {
    /// Run a program that holds no conversation: told its task as it starts,
    /// and read when it ends.
    async fn run_once(
        &mut self,
        inbox: &mut mpsc::UnboundedReceiver<Told>,
        so_far: &mut SoFar,
    ) -> Outcome {
        let task = match &self.first {
            First::Contract(blocks) => blocks
                .iter()
                .filter_map(|block| match block {
                    Block::Text(text) => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n\n"),
            First::GoOn(words) => words.clone(),
        };
        let prepared = match self.sign_in() {
            Ok(sign_in) => self.prepare(sign_in.as_ref(), None, None, &task).await,
            Err(why) => Err(why),
        };
        let (prepared, folder, server) = match prepared {
            Ok(prepared) => prepared,
            Err(why) => {
                return Outcome::ended(Ending::plain(ProgramTaskEnding::NotStarted, why));
            }
        };
        let (_folder, mut server) = (folder, server);
        let mut wall = Duration::from_millis(self.given.limits.wall_time_ms);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let process_id = self.supervisor.next_process_id();
        let mut mark = StartMark {
            programs: self.programs.clone(),
            given: self.given.clone(),
            process_id,
            calls: self.calls.clone(),
            started: None,
            failure: None,
        };
        let began = Instant::now();
        let credentials = match self.credentials(process_id) {
            Ok(credentials) => credentials,
            Err(why) => {
                server.finish().await;
                return Outcome::ended(Ending::plain(ProgramTaskEnding::NotStarted, why));
            }
        };
        let running = self.supervisor.run(self.launch(
            &prepared,
            process_id,
            // Held to its time here, where it may be given more.
            Duration::MAX,
            Some(stopped),
            credentials,
            &mut mark,
        ));
        let mut running = Box::pin(running);
        let mut asked: Option<Told> = None;
        let mut out_of_time = false;
        let counted = self.host.timing.counted;
        let ran = loop {
            let left = wall
                .saturating_sub(so_far.worked)
                .saturating_sub(began.elapsed().saturating_mul(counted))
                / counted.max(1);
            tokio::select! {
                ran = &mut running => break ran,
                Some(told) = inbox.recv() => match told {
                    Told::Cancel(_) | Told::Pause(_) => {
                        let _ = stop.send(true);
                        asked.get_or_insert(told);
                    }
                    Told::Extended(heard) => if !out_of_time {
                        if let Ok(now) = self.programs.task(self.given.id) {
                            wall = Duration::from_millis(now.limits.wall_time_ms);
                        }
                        let _ = heard.send(());
                    },
                    Told::Words => {}
                },
                () = tokio::time::sleep(left), if !out_of_time => {
                    out_of_time = true;
                    let _ = stop.send(true);
                }
            }
        };
        drop(running);
        server.finish().await;
        so_far.worked += began.elapsed().saturating_mul(counted);
        let ran = match ran {
            Ok(ran) => ran,
            Err(error) => {
                return Outcome::ended(Ending::plain(
                    if mark.started.is_some() {
                        ProgramTaskEnding::Failed
                    } else {
                        ProgramTaskEnding::NotStarted
                    },
                    error.to_string(),
                ));
            }
        };
        let answered = answer::read(answer::Ran {
            code: ran.exit_code,
            stdout: &ran.kept.0,
            produced: ran.produced.0,
            stderr: &ran.kept.1,
        });
        so_far.said.clone_from(&answered.words);
        match asked {
            Some(Told::Cancel(why)) => return Outcome::cancelled(&why),
            Some(Told::Pause(reason)) => {
                return Outcome::Paused {
                    reason,
                    until: None,
                };
            }
            _ => {}
        }
        if out_of_time {
            return Outcome::Paused {
                reason: ProgramPauseReason::OutOfTime,
                until: None,
            };
        }
        let note = (!answered.unresolved.is_empty()).then(|| answered.unresolved.join("; "));
        Outcome::ended(Ending {
            note,
            ..Ending::plain(
                if answered.finished {
                    ProgramTaskEnding::Finished
                } else {
                    ProgramTaskEnding::Failed
                },
                "",
            )
        })
    }

    /// Run a program that holds a conversation, once: started, talked with
    /// until there is no more to say, and let go.
    async fn run(&mut self, inbox: &mut mpsc::UnboundedReceiver<Told>, so_far: &mut SoFar) -> Next {
        let known = known::known(self.config.program);
        let sign_in = match self.sign_in() {
            Ok(sign_in) => sign_in,
            Err(why) => return Next::Done(self.not_begun(why)),
        };
        // Its plan is looked at before anything is asked of it, which takes no
        // model: a task on a plan that has run out is not begun.
        let look = async {
            match known {
                Some(known) => self.plan_look(known).await,
                None => None,
            }
        };
        let look = tokio::select! {
            biased;
            stopped = told_to_stop(inbox) => {
                return Next::Done(stopped.outcome(self.conversation.is_some()));
            }
            look = look => look,
        };
        if let Some(plan) = look {
            so_far.look_at(&plan, self.given.model.as_deref());
            let spent = plan.spent(self.given.model.as_deref());
            so_far.past.look(spent.is_some(), so_far.used.tokens());
            if let Some(until) = spent.filter(|_| !self.pays()) {
                return Next::Done(self.plan_spent(until));
            }
        }
        let kept = match self.kept() {
            Ok(kept) => kept,
            Err(why) => return Next::Done(self.not_begun(why)),
        };
        let made = known.and_then(|_| {
            MadeFolder::new(&self.places.work)
                .inspect_err(|error| tracing::warn!(%error, "no folder for what a program makes"))
                .ok()
        });
        let began = Instant::now();
        let waited_before = waited(&self.calls);
        // What its start says it had worked before.
        let before = u64::try_from(so_far.worked.as_millis()).unwrap_or(u64::MAX);
        self.given.worked_ms = self.given.worked_ms.max(before);
        let next = self
            .converse(
                inbox,
                so_far,
                sign_in.as_ref(),
                kept.as_ref(),
                made.as_ref(),
            )
            .await;
        so_far.worked += self.worked(began, waited_before);
        // What it made for its person, read once it has ended.
        if let (Some(known), Some(made)) = (known, made)
            && let Ok(task) = self.programs.task(self.given.id)
            && let Some(conversation) = &task.conversation_id
        {
            let (files, passed_over) = made.take(known, conversation);
            if passed_over > 0 {
                tracing::info!(passed_over, "files a program made were not kept");
            }
            match self.programs.keep_made(&self.given, &self.secrets, files) {
                Ok(files) => {
                    // A later run's file takes the place of one of its name.
                    so_far
                        .made
                        .retain(|(name, _)| !files.iter().any(|(new, _)| new == name));
                    so_far.made.extend(files);
                }
                Err(error) => tracing::warn!(%error, "what a program made could not be kept"),
            }
        }
        next
    }

    /// Why a task that never began its first run does not, or one taken up
    /// again cannot go on.
    fn not_begun(&self, why: String) -> Outcome {
        Outcome::ended(Ending::plain(
            if self.given.runs == 0 {
                ProgramTaskEnding::NotStarted
            } else {
                ProgramTaskEnding::Failed
            },
            why,
        ))
    }

    /// Whether it goes on once its plan has nothing left, as its person's
    /// configuration lets it, for so many tokens.
    fn pays(&self) -> bool {
        self.config.pay_past_plan && self.given.limits.past_plan_tokens.is_some()
    }

    /// Its plan has nothing left: a task that began waits for it, and one that
    /// did not is not begun.
    fn plan_spent(&self, until: Option<oath_core::Timestamp>) -> Outcome {
        if self.given.runs > 0 {
            return Outcome::Paused {
                reason: ProgramPauseReason::PlanSpent,
                until,
            };
        }
        let when = until.map_or_else(String::new, |at| format!(" until {}", at.to_rfc3339()));
        Outcome::ended(Ending::plain(
            ProgramTaskEnding::NotStarted,
            format!(
                "{}'s plan has nothing left for this model{when}, so it was not begun: give the \
                 task to another worker, to another of its models, or again then",
                self.name
            ),
        ))
    }

    /// Where its conversation is kept, held to what it should be where it is
    /// taken up.
    fn kept(&self) -> Result<Option<KeptConversation>, String> {
        let Some(how) = known::Conversations::of(&self.config) else {
            return if self.conversation.is_some() {
                Err(NOT_KEPT.to_owned())
            } else {
                Ok(None)
            };
        };
        let kept = KeptConversation::at(&self.places.conversation)
            .map_err(|error| format!("its conversation cannot be kept: {error}"))?;
        match self.conversation.as_deref() {
            None => Ok(Some(kept)),
            Some(conversation) => match kept.ready(&how, conversation) {
                Ok(()) => Ok(Some(kept)),
                Err(NotKept::Gone) => Err(
                    "its conversation is no longer kept, so it cannot be gone on in; give the \
                     task again as a new one"
                        .to_owned(),
                ),
                Err(error) => Err(format!("its conversation cannot be taken up: {error}")),
            },
        }
    }

    /// Start the program and open its conversation, or take it up again, unless
    /// it is told to stop meanwhile.
    async fn begin(
        &mut self,
        inbox: &mut mpsc::UnboundedReceiver<Told>,
        sign_in: Option<&ProgramSignIn>,
        kept: Option<&KeptConversation>,
        made: Option<&MadeFolder>,
    ) -> Result<Talking, Outcome> {
        let (prepared, folder, server) = self
            .prepare(sign_in, kept, made, "")
            .await
            .map_err(|why| self.not_begun(why))?;
        let process_id = self.supervisor.next_process_id();
        let mut mark = StartMark {
            programs: self.programs.clone(),
            given: self.given.clone(),
            process_id,
            calls: self.calls.clone(),
            started: None,
            failure: None,
        };
        let credentials = self
            .credentials(process_id)
            .map_err(|why| self.not_begun(why))?;
        let channel = self
            .supervisor
            .start_extension(self.launch(
                &prepared,
                process_id,
                Duration::MAX,
                None,
                credentials,
                &mut mark,
            ))
            .await;
        if let Some(error) = mark.failure {
            return Err(Outcome::failed(format!("its host failed: {error}")));
        }
        let channel = match (channel, mark.started) {
            (Ok(channel), Some(started)) => (channel, started),
            (Err(error), started) => {
                let why = format!("its sandbox would not start it: {error}");
                return Err(if started.is_some() {
                    Outcome::failed(why)
                } else {
                    self.not_begun(why)
                });
            }
            (Ok(_), None) => return Err(Outcome::failed("its start was not recorded")),
        };
        let (mut channel, started) = channel;
        if let Some(line) = &prepared.first_line
            && let Err(error) = channel.stdin.write_all(line).await
        {
            channel.control.stop();
            return Err(Outcome::failed(format!("it ended as it started: {error}")));
        }
        let control = channel.control;
        let client = Arc::new(AcpClient::connect(
            channel.stdout,
            channel.stdin,
            Arc::new(Side {
                to: self.hearing.ear.to.clone(),
                may: May::of(&self.config, sign_in, self.given.writes()),
                calls: self.calls.clone(),
                terminals: self.offers_terminals().then(|| {
                    crate::program_terminal::Terminals::of(
                        self.calls.clone(),
                        Arc::clone(&self.supervisor),
                    )
                }),
            }),
        ));
        let held = HeldForRun {
            _prepared: prepared,
            _socket: folder,
            server,
        };
        // Paused before it has a conversation to take up, it is let open one
        // first, so that nothing is lost by it.
        let had_one = self.conversation.is_some();
        let mut pausing = None;
        let opened = {
            let opening = self.open(&client, sign_in.and_then(ProgramSignIn::method), started);
            let mut opening = std::pin::pin!(opening);
            loop {
                tokio::select! {
                    biased;
                    stopped = told_to_stop(inbox), if pausing.is_none() => match stopped {
                        ToldToStop::Paused(reason) if !had_one => pausing = Some(reason),
                        stopped => break Err(stopped.outcome(true)),
                    },
                    opened = &mut opening => break Ok(opened),
                }
            }
        };
        let opened = match (opened, pausing) {
            (Ok(Ok(_)), Some(reason)) => Err(Outcome::Paused {
                reason,
                until: None,
            }),
            (opened, _) => opened,
        };
        let opened = match opened {
            Ok(opened) => opened,
            Err(outcome) => {
                drop(client);
                control.stop();
                control.ended().await;
                let mut held = held;
                held.server.finish().await;
                return Err(outcome);
            }
        };
        match opened {
            Ok((abilities, opened, model)) => Ok(Talking {
                client,
                control,
                abilities,
                conversation: opened.conversation_id,
                started,
                model,
                held,
            }),
            Err(error) => {
                control.stop();
                control.ended().await;
                let complained = control.stderr_tail(400);
                let complained = complained.trim();
                let why = match error {
                    Opening::Acp(AcpError::NotSignedIn) => format!(
                        "{} says it is not signed in: its person signs in again with `oath \
                         agents sign-in {}`",
                        self.name, self.name
                    ),
                    Opening::Acp(AcpError::NoSuchConversation) => {
                        "it no longer has the conversation it was to go on in; give the task \
                         again as a new one"
                            .to_owned()
                    }
                    Opening::Acp(error) => format!("it did not open a conversation: {error}"),
                    Opening::Asked(why) => why,
                };
                Err(Outcome::failed(if complained.is_empty() {
                    why
                } else {
                    format!("{why} (it complained: {})", screened(complained, 400))
                }))
            }
        }
    }

    /// Whether it is offered terminals of this host's: a program its person gives
    /// the command of, which then runs its commands apart from its sign-in. One
    /// this host knows is given a tool for them.
    fn offers_terminals(&self) -> bool {
        known::known(self.config.program).is_none() && self.calls.runs()
    }

    /// The way a program that wants to be told at each start how it is signed in
    /// is told: the one its person signed in by, or for one given a key, the one
    /// its configuration names or the only one it sees to itself.
    fn way_signed_in(
        &self,
        abilities: &oath_extensions::acp::Abilities,
        signed_in_by: Option<&str>,
    ) -> Option<String> {
        let named = self
            .config
            .sign_in
            .as_ref()
            .and_then(|way| way.method.as_deref())
            .or(signed_in_by);
        let mut own = abilities
            .sign_ins
            .iter()
            .filter(|method| method.terminal.is_none())
            .map(|method| method.id.clone());
        match named {
            Some(named) => own.find(|id| id == named),
            None if self.config.env.is_empty() => None,
            // Which of several takes a key is its person's to say.
            None => own.next().filter(|_| own.next().is_none()),
        }
    }

    /// Open a conversation, or take its own up again.
    async fn conversation(
        &self,
        client: &AcpClient,
        abilities: &oath_extensions::acp::Abilities,
        servers: &[ToolServer],
    ) -> Result<Opened, AcpError> {
        let folder = oath_execution::sandbox::WORKSPACE_TARGET;
        match &self.conversation {
            None => client.open(folder, servers).await,
            Some(conversation) => {
                client
                    .take_up(abilities, conversation, folder, servers)
                    .await
            }
        }
    }

    /// Agree the protocol, open or take up the conversation, and set the model
    /// and the effort asked for.
    async fn open(
        &mut self,
        client: &AcpClient,
        signed_in_by: Option<&str>,
        started: EventId,
    ) -> Result<(oath_extensions::acp::Abilities, Opened, Option<String>), Opening> {
        let offers = ClientOffers {
            terminal: self.offers_terminals(),
        };
        let abilities = client.initialize(env!("CARGO_PKG_VERSION"), offers).await?;
        // A known program finds its tools' server in its configuration, where
        // its limit on how long one may take is turned off; any other is told
        // of it here.
        let servers = if known::known(self.config.program).is_some() {
            Vec::new()
        } else {
            vec![ToolServer {
                name: agent_file::TOOLS.to_owned(),
                command: self.host.tools.command(),
            }]
        };
        let mut opened = match self.conversation(client, &abilities, &servers).await {
            Err(AcpError::NotSignedIn) => {
                let way = self
                    .way_signed_in(&abilities, signed_in_by)
                    .ok_or(AcpError::NotSignedIn)?;
                client.authenticate(&way).await?;
                self.conversation(client, &abilities, &servers).await?
            }
            other => other?,
        };
        self.remember_offers(&opened.settings, &abilities);
        self.choose(client, &mut opened).await?;
        let of = |category: &str| {
            setting(&opened.settings, category).map(|s| {
                let title = s
                    .options
                    .iter()
                    .find(|(value, _)| *value == s.current)
                    .map(|(_, title)| title.clone());
                (s.current.clone(), title)
            })
        };
        let (model, title) =
            of("model").map_or((None, None), |(value, title)| (Some(value), title));
        let effort = of("thought_level").map(|(value, _)| value);
        let named = |name: String| cut_bytes(&name, ProgramTask::MAX_NAMED_BYTES).to_owned();
        self.programs
            .opened(
                &self.given,
                &opened.conversation_id,
                model.clone().map(named),
                effort.map(named),
                abilities.version.clone().map(named),
                started,
            )
            .map_err(|error| Opening::Asked(format!("its host failed: {error}")))?;
        self.conversation = Some(opened.conversation_id.clone());
        Ok((abilities, opened, title.or(model)))
    }

    /// Set the model and the effort the task names, or, for a verifier that
    /// names none, a model of another family than its maker's where there is
    /// one.
    async fn choose(&self, client: &AcpClient, opened: &mut Opened) -> Result<(), Opening> {
        let mut wanted: Vec<(String, String)> = Vec::new();
        {
            let models = setting(&opened.settings, "model");
            let efforts = setting(&opened.settings, "thought_level");
            let listed = |setting: &Setting| {
                setting
                    .options
                    .iter()
                    .map(|(value, _)| value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            if let Some(asked) = &self.given.model {
                let models = models.ok_or_else(|| {
                    Opening::Asked("it offers no choice of model, and one was asked for".into())
                })?;
                let (model, effort) =
                    model_and_effort(models, efforts, asked).ok_or_else(|| {
                        Opening::Asked(format!(
                            "it has no model {asked:?}; it has {}",
                            listed(models)
                        ))
                    })?;
                wanted.push((models.id.clone(), model.to_owned()));
                if let (Some(effort), Some(efforts)) = (effort, efforts) {
                    wanted.push((efforts.id.clone(), effort.to_owned()));
                }
            } else if let (Some(maker), Some(models)) = (&self.other_than, models)
                && family(maker) == family(&models.current)
                && let Some((other, _)) = models
                    .options
                    .iter()
                    .find(|(value, _)| family(value) != family(maker))
            {
                wanted.push((models.id.clone(), other.clone()));
            }
            if let Some(asked) = &self.given.effort {
                let efforts = efforts.ok_or_else(|| {
                    Opening::Asked("it offers no choice of effort, and one was asked for".into())
                })?;
                let effort = option_named(efforts, asked).ok_or_else(|| {
                    Opening::Asked(format!(
                        "it has no effort {asked:?}; it has {}",
                        listed(efforts)
                    ))
                })?;
                wanted.push((efforts.id.clone(), effort.to_owned()));
            }
        }
        for (id, value) in wanted {
            let now = opened.settings.iter().find(|s| s.id == id);
            if now.is_some_and(|s| s.current == value) {
                continue;
            }
            let settings = client.set(&opened.conversation_id, &id, &value).await?;
            if !settings.is_empty() {
                opened.settings = settings;
            }
        }
        Ok(())
    }

    /// Remember what models and efforts the program offers, for the next
    /// delegation to name them. What cannot be written is found again.
    fn remember_offers(&self, settings: &[Setting], can: &oath_extensions::acp::Abilities) {
        Offers::seen(settings, can).remember(&self.places.offers);
    }
}

/// Why a conversation did not open.
enum Opening {
    /// The program did not.
    Acp(AcpError),
    /// It did, and could not be what was asked for.
    Asked(String),
}

impl From<AcpError> for Opening {
    fn from(error: AcpError) -> Self {
        Self::Acp(error)
    }
}

/// What a program offered when it was last spoken to, remembered so a delegation
/// can name a model before it starts and its person is told what it lacks before
/// they enable it. Never relied on: a name it does not have is refused by the
/// program's own list.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Offers {
    /// Its models, by its names for them.
    pub(crate) models: Vec<String>,
    /// The efforts its models take, by its words for them.
    pub(crate) efforts: Vec<String>,
    /// What it said it can do.
    #[serde(default)]
    pub(crate) can: Option<Can>,
}

/// What a program that speaks the protocol said it can do of what one may.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Can {
    /// It takes a conversation up again.
    pub(crate) resume: bool,
    /// It takes pictures.
    pub(crate) images: bool,
    /// It takes files that are not words.
    pub(crate) files: bool,
}

impl Offers {
    /// What a program with `settings` for its conversation, that said it `can`
    /// so much, offers.
    pub(crate) fn seen(settings: &[Setting], can: &oath_extensions::acp::Abilities) -> Self {
        let names = |category: &str| {
            setting(settings, category)
                .map(|s| {
                    s.options
                        .iter()
                        .take(64)
                        .map(|(value, _)| cut_bytes(value, 128).to_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        Self {
            models: names("model"),
            efforts: names("thought_level"),
            can: Some(Can {
                resume: can.resume || can.load,
                images: can.images,
                files: can.files,
            }),
        }
    }

    /// What is remembered at `path`; nothing where nothing is.
    pub(crate) fn read(path: &std::path::Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// Remember it at `path`. What cannot be written is found again.
    pub(crate) fn remember(self, path: &std::path::Path) {
        if self == Self::read(path) {
            return;
        }
        let written = serde_json::to_vec(&self)
            .map_err(std::io::Error::from)
            .and_then(|bytes| std::fs::write(path, bytes));
        if let Err(error) = written {
            tracing::debug!(%error, "what a program offers could not be remembered");
        }
    }
}

/// How long the calls of a program, and its own questions, have waited so far.
fn waited(calls: &ProgramCalls) -> Duration {
    let waits = *calls.waits().borrow();
    waits.waited + waits.since.map_or(Duration::ZERO, |since| since.elapsed())
}

/// One prompt under way: which it is, and how its turn ended.
type Prompting =
    std::pin::Pin<Box<dyn std::future::Future<Output = (u64, Result<Stopped, AcpError>)> + Send>>;

/// A conversation as it goes: everything one run holds that is not kept past
/// it.
struct Going {
    talking: Talking,
    prompts: FuturesUnordered<Prompting>,
    /// The number of the last prompt sent.
    last: u64,
    /// How that one ended, while one before it has not been answered.
    ended: Option<Result<Stopped, AcpError>>,
    /// What it said since its last step.
    words: String,
    /// What this turn used so far, as it says.
    turn: TurnUsage,
    /// When its conversation was gone on with, and how long it had waited by
    /// then.
    since: (Instant, Duration),
    /// Its steps whose beginning is recorded, by its identities for them.
    begun: std::collections::BTreeSet<String>,
    waiting: Vec<Waiting>,
    /// What it is told when its turn ends, for a program that takes no more
    /// words within one.
    queued: Vec<String>,
    /// Its turn was stopped so that it can be told something.
    interrupted: bool,
    /// Told to finish, why, and by when at the latest.
    stopping: Option<(ProgramPauseReason, Option<Instant>)>,
    /// Whether anything came of this turn.
    moved: bool,
    asked_to_report: bool,
    going_on: u32,
    /// Whether it was told what of its changes cannot be made a change set.
    unmade_told: bool,
    /// Search was allowed: taken up again with it once its turn ends.
    searching: bool,
}

impl Going {
    /// Say `blocks`, its turn beginning or, in one it is in, steered.
    fn say(&mut self, blocks: Vec<Block>) {
        let can = &self.talking.abilities;
        // What it said it cannot take is named to it in words, and where it is.
        let blocks: Vec<Block> = blocks
            .into_iter()
            .map(|block| block.within(can.images, can.files))
            .collect();
        self.last += 1;
        self.ended = None;
        let number = self.last;
        self.moved = false;
        // Said now, so that nothing said after it overtakes it.
        let turn = self
            .talking
            .client
            .prompt(&self.talking.conversation, &blocks);
        self.prompts
            .push(Box::pin(async move { (number, turn.await) }));
    }

    fn tell(&mut self, words: &str) {
        self.say(vec![Block::Text(words.to_owned())]);
    }

    /// What it has used in all, `so_far` and in the turn it is in.
    fn used(&self, so_far: &SoFar) -> ProgramReport {
        let mut used = add(&so_far.used, self.turn);
        let past = so_far.past.past(used.tokens());
        if past > 0 {
            used.past_plan_tokens = Some(past);
        }
        used
    }
}

/// `before` with one turn's tokens added.
fn add(before: &ProgramReport, turn: TurnUsage) -> ProgramReport {
    let sum = |held: Option<u64>, more: u64| {
        (held.is_some() || more > 0).then(|| held.unwrap_or(0).saturating_add(more))
    };
    ProgramReport {
        input_tokens: sum(before.input_tokens, turn.input),
        cached_tokens: sum(before.cached_tokens, turn.cached),
        output_tokens: sum(before.output_tokens, turn.output),
        ..before.clone()
    }
}

/// `text` as one line a list can show, past the secret gate.
fn title(text: &str) -> Option<String> {
    let line = crate::agents::one_line(text.trim());
    let line = screened(&line, MAX_TITLE);
    let line = cut_bytes(&line, MAX_TITLE).trim().to_owned();
    (!line.is_empty()).then_some(line)
}

impl Worker {
    /// Hold the conversation until this run is over, and let the program go.
    async fn converse(
        &mut self,
        inbox: &mut mpsc::UnboundedReceiver<Told>,
        so_far: &mut SoFar,
        sign_in: Option<&ProgramSignIn>,
        kept: Option<&KeptConversation>,
        made: Option<&MadeFolder>,
    ) -> Next {
        let talking = match self.begin(inbox, sign_in, kept, made).await {
            Ok(talking) => talking,
            Err(outcome) => return Next::Done(outcome),
        };
        let mut going = Going {
            talking,
            prompts: FuturesUnordered::new(),
            ended: None,
            last: 0,
            words: String::new(),
            turn: TurnUsage::default(),
            since: (Instant::now(), waited(&self.calls)),
            begun: std::collections::BTreeSet::new(),
            waiting: Vec::new(),
            queued: Vec::new(),
            interrupted: false,
            stopping: None,
            moved: false,
            asked_to_report: false,
            going_on: 0,
            unmade_told: false,
            searching: false,
        };
        let first = match &self.first {
            First::Contract(blocks) => blocks.clone(),
            First::GoOn(words) => vec![Block::Text(words.clone())],
        };
        self.begin_with(&mut going, first);
        let next = self.listen(inbox, so_far, &mut going).await;
        // Whatever it was asked is asked no more, and it is let go so that
        // what it was doing is saved.
        let answer_awaited = matches!(
            next,
            Next::Done(Outcome::Paused {
                reason: ProgramPauseReason::Question,
                ..
            })
        );
        for waiting in going.waiting.drain(..) {
            let _ = waiting.reply.send(None);
            // Asked again if it still matters, but for what it is paused to
            // wait for.
            if !answer_awaited {
                self.settle(waiting.id, false);
            }
        }
        lock(&self.asking).clear();
        if !going.prompts.is_empty() {
            let _ = going.talking.client.cancel(&going.talking.conversation);
            let _ = tokio::time::timeout(LETTING_GO, async {
                while let Some((_, ended)) = going.prompts.next().await {
                    if let Ok(Stopped {
                        usage: Some(usage), ..
                    }) = ended
                    {
                        going.turn = usage;
                    }
                }
            })
            .await;
        }
        self.flush(&mut going, so_far);
        so_far.used = going.used(so_far);
        going
            .talking
            .client
            .close(&going.talking.abilities, &going.talking.conversation)
            .await;
        if tokio::time::timeout(LETTING_GO, going.talking.control.ended())
            .await
            .is_err()
        {
            going.talking.control.stop();
            going.talking.control.ended().await;
        }
        // The calls it had open are over with it, each recorded so and what it
        // asked its person withdrawn, before anything else comes of its task.
        going.talking.held.server.finish().await;
        // Its plan once more, now that it is done with it.
        if let Some(known) = known::known(self.config.program)
            && let Some(plan) = self.plan_look(known).await
        {
            so_far.look_at(&plan, going.talking.model.as_deref());
        }
        next
    }

    /// Listen to the program and to whoever speaks to it, until there is no
    /// more to say.
    async fn listen(
        &mut self,
        inbox: &mut mpsc::UnboundedReceiver<Told>,
        so_far: &mut SoFar,
        going: &mut Going,
    ) -> Next {
        let timing = self.host.timing;
        let mut limits = self.given.limits;
        // Read as it is now: it may have been given more as it started.
        if let Ok(now) = self.programs.task(self.given.id) {
            limits = now.limits;
        }
        let (began, waited_before) = going.since;
        let mut bus = self.programs.writer.subscribe();
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut looked = Instant::now();
        let control = Arc::clone(&going.talking.control);
        loop {
            tokio::select! {
                biased;
                told = inbox.recv() => match told {
                    None => return Next::Done(Outcome::Paused {
                        reason: ProgramPauseReason::HostStopped,
                        until: None,
                    }),
                    Some(Told::Cancel(why)) => return Next::Done(Outcome::cancelled(&why)),
                    Some(Told::Pause(reason)) => {
                        return Next::Done(Outcome::Paused { reason, until: None });
                    }
                    Some(Told::Words) => {
                        self.pass_on(going, so_far).await;
                    }
                    Some(Told::Extended(heard)) => {
                        if let Ok(now) = self.programs.task(self.given.id) {
                            limits = now.limits;
                        }
                        going.stopping = None;
                        let _ = heard.send(());
                    }
                },
                Some(heard) = self.hearing.from.recv() => match heard {
                    FromProgram::Update(update, step) => {
                        self.update(going, so_far, update, step);
                        if going.stopping.is_none()
                            && let Some(what) = limits.reached(&going.used(so_far))
                        {
                            tracing::info!(task = %self.given.id, what, "a program used what its task may");
                            going.stopping = Some((
                                ProgramPauseReason::BudgetSpent,
                                Some(Instant::now() + timing.grace),
                            ));
                            self.steer(going, USED_UP.to_owned()).await;
                        }
                    }
                    FromProgram::Asked(question, reply) => {
                        self.flush(going, so_far);
                        self.ask(going, question, reply);
                    }
                    FromProgram::Refused => so_far.used.refused_actions += 1,
                    FromProgram::Reported(report) => {
                        going.moved = true;
                        so_far.report = Some(*report);
                    }
                    FromProgram::MaySearch if !self.search => {
                        self.search = true;
                        self.calls.searches();
                        going.searching = true;
                        // Its call has been answered; what it does next is done
                        // with its search there.
                        let _ = going.talking.client.cancel(&going.talking.conversation);
                    }
                    FromProgram::MaySearch => {}
                    FromProgram::Plan(plan) => if let Some(plan) = plan {
                        let model = going.talking.model.as_deref();
                        so_far.look_at(&plan, model);
                        let used = going.used(so_far).tokens();
                        so_far.past.look(plan.spent(model).is_some(), used);
                    },
                },
                Some((number, ended)) = going.prompts.next(), if !going.prompts.is_empty() => {
                    if let Ok(Stopped { usage: Some(usage), .. }) = &ended {
                        going.turn = *usage;
                    }
                    so_far.used = going.used(so_far);
                    going.turn = TurnUsage::default();
                    // One that a later prompt took over says nothing more: how
                    // the last ended is how its turn did, whichever of them it
                    // answers first.
                    if number == going.last {
                        going.ended = Some(ended);
                    }
                    if !going.prompts.is_empty() {
                        continue;
                    }
                    let Some(ended) = going.ended.take() else {
                        continue;
                    };
                    self.flush(going, so_far);
                    if let Some(next) = self.after_turn(going, so_far, ended).await {
                        return next;
                    }
                }
                _ = control.ended() => {
                    return self.fell(going, so_far);
                }
                event = bus.recv(), if !going.waiting.is_empty() => {
                    let turns_on = match &event {
                        Ok(event) => event.session_id == Some(self.given.session_id)
                            && match &event.payload {
                                DomainEvent::TurnCompleted(_) => true,
                                DomainEvent::ToolCallRequested(call) => {
                                    call.tool_name == "agents.join"
                                }
                                _ => false,
                            },
                        // Fell behind: anything may have happened.
                        Err(_) => true,
                    };
                    if turns_on {
                        self.unanswered(going);
                    }
                }
                _ = tick.tick() => {
                    let worked = so_far.worked + self.worked(began, waited_before);
                    let wall = Duration::from_millis(limits.wall_time_ms);
                    let lead = timing.wrap_up.min(wall / 4);
                    if worked >= wall {
                        return Next::Done(Outcome::Paused {
                            reason: ProgramPauseReason::OutOfTime,
                            until: None,
                        });
                    }
                    if worked + lead >= wall && going.stopping.is_none() {
                        going.stopping = Some((ProgramPauseReason::OutOfTime, None));
                        self.steer(going, TIME_IS_SHORT.to_owned()).await;
                    }
                    if let Some((reason, Some(by))) = going.stopping
                        && Instant::now() >= by
                    {
                        return Next::Done(Outcome::Paused { reason, until: None });
                    }
                    if going
                        .waiting
                        .iter()
                        .any(|waiting| waiting.since.elapsed() >= timing.patience)
                    {
                        return Next::Done(Outcome::Paused {
                            reason: ProgramPauseReason::Question,
                            until: None,
                        });
                    }
                    if (limits.plan_percent.is_some() || self.pays())
                        && looked.elapsed() >= timing.looks
                    {
                        looked = Instant::now();
                        self.look_at_plan();
                    }
                }
            }
        }
    }

    /// How long it has worked since `began`, less what it waited meanwhile.
    fn worked(&self, began: Instant, waited_before: Duration) -> Duration {
        began
            .elapsed()
            .saturating_sub(waited(&self.calls).saturating_sub(waited_before))
            .saturating_mul(self.host.timing.counted)
    }

    /// Tell the program more while it works: in the turn it is in where it
    /// takes that, and otherwise in place of it, its turn stopped first.
    async fn steer(&self, going: &mut Going, words: String) {
        let steered = known::known(self.config.program).is_some_and(|known| known.steered);
        if going.prompts.is_empty() || steered {
            going.tell(&words);
        } else {
            going.queued.push(words);
            let _ = going.talking.client.cancel(&going.talking.conversation);
        }
    }

    /// How far its task has come.
    fn come(&self, going: &Going, so_far: &SoFar) -> ProgramSoFar {
        let (began, waited_before) = going.since;
        let worked = so_far.worked + self.worked(began, waited_before);
        ProgramSoFar {
            worked_ms: u64::try_from(worked.as_millis()).unwrap_or(u64::MAX),
            used: going.used(so_far),
        }
    }

    /// Record what it said since its last step.
    fn flush(&self, going: &mut Going, so_far: &mut SoFar) {
        let words = std::mem::take(&mut going.words);
        if words.trim().is_empty() {
            return;
        }
        let come = self.come(going, so_far);
        if let Err(error) = self
            .programs
            .said(&self.given, &words, come, going.talking.started)
        {
            tracing::warn!(%error, "what a program said could not be recorded");
        }
        so_far.said = words;
        so_far.silent_since = false;
    }

    /// Take in one thing it said of its work.
    fn update(&self, going: &mut Going, so_far: &mut SoFar, update: Update, step: Option<Step>) {
        let started = going.talking.started;
        let recorded = match update {
            Update::Said(text) => {
                going.moved = true;
                going.words.push_str(&text);
                Ok(())
            }
            // Its reasoning is its own, as a provider's is: never recorded.
            Update::Thought(_) => Ok(()),
            Update::Usage(turn, cost) => {
                going.turn = turn.unwrap_or(going.turn);
                if let Some(cost) = cost {
                    so_far.costs(cost);
                }
                Ok(())
            }
            // It may have taken another model by itself, or lists others now.
            Update::Settings(settings) => {
                self.remember_offers(&settings, &going.talking.abilities);
                self.uses(going, &settings)
            }
            Update::Plan(entries) => {
                let entries: Vec<ProgramPlanEntry> = entries
                    .into_iter()
                    .filter_map(|(entry, status)| {
                        Some(ProgramPlanEntry {
                            title: title(&entry)?,
                            status: match status.as_str() {
                                "in_progress" => ProgramPlanStatus::InProgress,
                                "completed" => ProgramPlanStatus::Completed,
                                _ => ProgramPlanStatus::Pending,
                            },
                        })
                    })
                    .collect();
                if entries.is_empty() {
                    Ok(())
                } else {
                    self.programs.planned(&self.given, entries, started)
                }
            }
            Update::Step(heard) => {
                going.moved = true;
                self.flush(going, so_far);
                let unnamed = || "a step it gave no name".to_owned();
                match step {
                    Some(Step {
                        title: named,
                        kind,
                        ended: Some(failed),
                    }) => {
                        let began = going.begun.remove(&heard.id);
                        let come = self.come(going, so_far);
                        self.programs.step(
                            &self.given,
                            ProgramStep {
                                kind,
                                title: title(&named).unwrap_or_else(unnamed),
                                failed,
                            },
                            began,
                            come,
                            started,
                        )
                    }
                    // Once it says what it is.
                    Some(Step {
                        title: named, kind, ..
                    }) if heard.title.is_some() && going.begun.insert(heard.id.clone()) => {
                        self.programs.step_began(
                            &self.given,
                            kind,
                            title(&named).unwrap_or_else(unnamed),
                            started,
                        )
                    }
                    _ => Ok(()),
                }
            }
        };
        if let Err(error) = recorded {
            tracing::warn!(%error, "a program's step could not be recorded");
        }
    }

    /// Record the model and the effort it says it now uses, where either is
    /// another than before.
    fn uses(&self, going: &mut Going, settings: &[Setting]) -> RuntimeResult<()> {
        let of = |category| {
            let setting = setting(settings, category)?;
            let titled = setting.options.iter().find(|(v, _)| *v == setting.current);
            let title = titled.map_or_else(|| setting.current.clone(), |(_, title)| title.clone());
            Some((setting.current.clone(), title))
        };
        let (model, effort) = (of("model"), of("thought_level"));
        let now = self.programs.task(self.given.id)?;
        let named = |of: &Option<(String, String)>| {
            let (value, _) = of.as_ref()?;
            Some(cut_bytes(value, ProgramTask::MAX_NAMED_BYTES).to_owned())
        };
        let (model_named, effort_named) = (
            named(&model).or_else(|| now.model.clone()),
            named(&effort).or_else(|| now.effort.clone()),
        );
        if model_named == now.model && effort_named == now.effort {
            return Ok(());
        }
        going.talking.model = model.map(|(_, title)| title).or(going.talking.model.take());
        self.programs.opened(
            &self.given,
            &going.talking.conversation,
            model_named,
            effort_named,
            now.program_version,
            going.talking.started,
        )
    }

    /// Put its question to the agent that delegated its task.
    fn ask(&self, going: &mut Going, question: Question, reply: oneshot::Sender<Option<Value>>) {
        match self
            .programs
            .asked(&self.given, &question.words(), Some(going.talking.started))
        {
            Ok(id) => {
                lock(&self.asking).push((id, question.clone()));
                going.waiting.push(Waiting {
                    id,
                    question,
                    reply,
                    since: Instant::now(),
                    _wait: self.calls.asks(),
                });
            }
            Err(error) => {
                tracing::warn!(%error, "a program's question could not be recorded");
                let _ = reply.send(None);
            }
        }
    }

    /// Begin a run with `first`, and whatever the program was told while it did
    /// not run.
    fn begin_with(&self, going: &mut Going, mut first: Vec<Block>) {
        let unsaid = self.unsaid();
        // What it asked before it stopped is answered by what it is told now,
        // or by nobody.
        for asked in self
            .programs
            .open_questions(&self.given)
            .unwrap_or_default()
        {
            self.settle(asked, !unsaid.is_empty());
        }
        first.extend(unsaid.iter().map(|words| Block::Text(words.words())));
        going.say(first);
        self.given_to_it(going, &unsaid);
    }

    fn unsaid(&self) -> Vec<Unsaid> {
        self.programs
            .unsaid(&self.given)
            .inspect_err(
                |error| tracing::warn!(%error, "what a program was told could not be read"),
            )
            .unwrap_or_default()
    }

    /// What cannot be recorded as given is given again, which is said twice
    /// rather than never.
    fn given_to_it(&self, going: &Going, words: &[Unsaid]) {
        if let Err(error) = self
            .programs
            .given_to_it(&self.given, words, going.talking.started)
        {
            tracing::warn!(%error, "that a program was told something could not be recorded");
        }
    }

    /// Give the program what it was told: an answer to a question it waits on
    /// there, and the rest in the turn it is in, where it takes that, or else
    /// once that turn, stopped for it, is over. Whether it was told anything in
    /// a prompt.
    async fn pass_on(&self, going: &mut Going, so_far: &mut SoFar) -> bool {
        let mut given = Vec::new();
        let mut rest = Vec::new();
        for words in self.unsaid() {
            if self.fill(going, &words) {
                given.push(words);
            } else {
                rest.push(words);
            }
        }
        let steered = known::known(self.config.program).is_some_and(|known| known.steered);
        let now = !rest.is_empty() && (going.prompts.is_empty() || steered);
        if now {
            // What it reported stands for what it had been told.
            so_far.report = None;
            going.asked_to_report = false;
            going.say(
                rest.iter()
                    .map(|words| Block::Text(words.words()))
                    .collect(),
            );
            given.append(&mut rest);
        } else if !rest.is_empty() && !going.interrupted {
            going.interrupted = true;
            let _ = going.talking.client.cancel(&going.talking.conversation);
        }
        self.given_to_it(going, &given);
        now
    }

    /// Whether `words` answered a question the program waits on. Where its form
    /// has no room for them it is declined, to be told them in words.
    fn fill(&self, going: &mut Going, words: &Unsaid) -> bool {
        let (at, body) = match words {
            Unsaid::Agent {
                message,
                asked: Some((question, _)),
            } => (
                going.waiting.iter().position(|w| w.id == *question),
                &message.body,
            ),
            // Its person, who sees its question, answers it by speaking to it,
            // where what they say is an answer to the one it asked.
            Unsaid::Person { body, .. } => match going.waiting.as_slice() {
                [only] if only.question.fill(body).is_ok() => (Some(0), body),
                _ => (None, body),
            },
            Unsaid::Agent { .. } => return false,
        };
        let Some(at) = at else {
            return false;
        };
        let waiting = going.waiting.remove(at);
        lock(&self.asking).retain(|(id, _)| *id != waiting.id);
        let filled = waiting.question.fill(body).ok();
        let answered = filled.is_some();
        let _ = waiting.reply.send(filled);
        // Declined, it is told the words instead, which answer it no less.
        self.settle(waiting.id, true);
        answered
    }

    /// Record that the question `id` is waited on no more.
    fn settle(&self, id: AgentMessageId, answered: bool) {
        if let Err(error) = self.programs.settled(&self.given, id, answered) {
            tracing::warn!(%error, "that a program's question is settled could not be recorded");
        }
    }

    /// Let go of each question nobody will answer now: the agent that
    /// delegated the task saw it and went on waiting without answering, or its
    /// turn ended.
    fn unanswered(&self, going: &mut Going) {
        let mut left = Vec::new();
        for waiting in going.waiting.drain(..) {
            match crate::messages::program_question_open(
                &self.programs.writer,
                &self.given,
                waiting.id,
            ) {
                Ok(true) => left.push(waiting),
                Ok(false) => {
                    lock(&self.asking).retain(|(id, _)| *id != waiting.id);
                    let _ = waiting.reply.send(None);
                    self.settle(waiting.id, false);
                }
                Err(error) => {
                    tracing::warn!(%error, "whether a question is still open could not be read");
                    left.push(waiting);
                }
            }
        }
        going.waiting = left;
    }

    /// It ended by itself, part way: taken up again once, and otherwise over.
    fn fell(&self, going: &mut Going, so_far: &mut SoFar) -> Next {
        self.flush(going, so_far);
        if so_far.report.is_some() {
            return Next::Done(Outcome::ended(Ending {
                note: None,
                ..Ending::plain(ProgramTaskEnding::Finished, "")
            }));
        }
        if !so_far.fell {
            so_far.fell = true;
            so_far.silent_since = true;
            tracing::warn!(
                task = %self.given.id,
                complained = screened(going.talking.control.stderr_tail(400).trim(), 400),
                "a program ended by itself; it is taken up again"
            );
            return Next::Again(HOST_STOPPED.to_owned());
        }
        let complained = going.talking.control.stderr_tail(400);
        let complained = complained.trim();
        Next::Done(Outcome::failed(if complained.is_empty() {
            "the program ended by itself, twice".to_owned()
        } else {
            format!(
                "the program ended by itself, twice (it complained: {})",
                screened(complained, 400)
            )
        }))
    }

    /// What comes after a turn of its ended.
    async fn after_turn(
        &mut self,
        going: &mut Going,
        so_far: &mut SoFar,
        ended: Result<Stopped, AcpError>,
    ) -> Option<Next> {
        if going.searching {
            return Some(Next::Again(format!(
                "The person says you may search the web now, with your tool `search_web`. {GO_ON}"
            )));
        }
        going.interrupted = false;
        if !going.queued.is_empty() {
            let words = std::mem::take(&mut going.queued).join("\n\n");
            going.tell(&words);
            return None;
        }
        if self.pass_on(going, so_far).await {
            return None;
        }
        let reason = match ended {
            Ok(stopped) => stopped.reason,
            Err(AcpError::Closed) => return Some(self.fell(going, so_far)),
            Err(error) => {
                if let Some(paused) = self.out_of_plan(going, so_far).await {
                    return Some(paused);
                }
                return Some(Next::Done(Outcome::failed(error.to_string())));
            }
        };
        if so_far.report.is_some() {
            return self.finished(going, so_far);
        }
        if let Some((reason, _)) = going.stopping {
            return Some(Next::Done(Outcome::Paused {
                reason,
                until: None,
            }));
        }
        match reason.as_str() {
            "refusal" => {
                return Some(Next::Done(Outcome::failed("its model declined to go on")));
            }
            "max_tokens" | "max_turn_requests" if going.going_on < MOST_GOING_ON => {
                going.going_on += 1;
                going.tell(GO_ON);
                return None;
            }
            _ => {}
        }
        // A turn that came to nothing may be the plan's end, however it is
        // said.
        if !going.moved
            && let Some(paused) = self.out_of_plan(going, so_far).await
        {
            return Some(paused);
        }
        if !going.asked_to_report {
            going.asked_to_report = true;
            going.tell(NO_REPORT);
            return None;
        }
        let shaped = self
            .programs
            .contract(&self.given)
            .is_ok_and(|task| task.result_schema.is_some());
        if shaped {
            return Some(Next::Done(Outcome::failed(
                "it gave no result in the shape its task asks for",
            )));
        }
        self.finished(going, so_far)
    }

    /// Its work is done, unless what it changed cannot be handed back: then it
    /// is told why, once, and puts it right.
    fn finished(&self, going: &mut Going, so_far: &mut SoFar) -> Option<Next> {
        if !going.unmade_told
            && let Err(oath_execution::isolation::WorkspaceError::Unpublishable { reason }) =
                self.programs.changes(&self.given)
        {
            going.unmade_told = true;
            so_far.report = None;
            going.tell(&format!(
                "What you changed cannot be handed back as it is ({reason}). Put that right, and \
                 report again."
            ));
            return None;
        }
        if so_far.report.is_none() && so_far.silent_since {
            return Some(Next::Done(Outcome::failed(
                "it ended by itself part way, and once taken up again gave no result",
            )));
        }
        Some(Next::Done(Outcome::ended(Ending {
            note: None,
            ..Ending::plain(ProgramTaskEnding::Finished, "")
        })))
    }

    /// Whether its plan has run out, asked of the program itself: its task is
    /// then paused until it returns.
    async fn out_of_plan(&self, going: &mut Going, so_far: &mut SoFar) -> Option<Next> {
        let known = known::known(self.config.program)?;
        let plan = self.plan_look(known).await?;
        let model = going.talking.model.as_deref();
        so_far.look_at(&plan, model);
        let used = going.used(so_far).tokens();
        let spent = plan.spent(model);
        so_far.past.look(spent.is_some(), used);
        spent.filter(|_| !self.pays()).map(|until| {
            Next::Done(Outcome::Paused {
                reason: ProgramPauseReason::PlanSpent,
                until,
            })
        })
    }
}

/// Why nothing goes on in a conversation nobody keeps.
pub(crate) const NOT_KEPT: &str = "nothing it said is kept once it stops: its configuration names \
     no folder of its `conversations`, so it cannot be gone on with; give the task again as a new \
     one";

/// Whether a paused task goes on by itself later, and not now.
pub(crate) fn goes_on_later(pause: ProgramPause) -> bool {
    pause.goes_on == Some(oath_core::program_agent::ProgramGoesOn::WhenItReturns)
}

/// How often a task that waits for its plan looks at the clock, which a host's
/// sleep does not stop.
const WALL_LOOK: Duration = Duration::from_secs(60);

/// How often what depends on the time is looked at.
const TICK: Duration = Duration::from_millis(500);

#[cfg(test)]
mod tests {
    use super::*;

    // What was used before the plan ran out is not past it, and what was used
    // since it was last seen with something left is, however it is looked at.
    #[test]
    fn what_a_task_used_past_its_plan_is_counted_from_when_it_was_last_seen_with_some() {
        let mut past = PastPlan::default();
        past.look(false, 100);
        assert_eq!(past.past(500), 0, "not known to be out");
        past.look(true, 500);
        assert_eq!(past.past(700), 600);
        past.look(true, 700);
        assert_eq!(past.past(900), 800);
        past.look(false, 900);
        assert_eq!(past.past(2_000), 800, "its plan came back");
        past.look(true, 2_000);
        assert_eq!(past.past(2_000), 1_900);
    }

    fn asked(kind: &str, paths: &[&str], input: Value) -> PermissionAsked {
        let step = serde_json::json!({"toolCallId": "1", "title": "t", "kind": kind});
        PermissionAsked {
            step: oath_extensions::acp::StepUpdate::read(&step).unwrap(),
            paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            input,
        }
    }

    // Its sign-in is no file of its work, however a program writes where it is: by
    // a path beside its folder, its home's sign, a link's scheme, an argument of
    // the step, or a folder that holds it.
    #[test]
    fn a_program_may_not_touch_its_sign_in_however_the_path_is_written() {
        let home = oath_execution::sandbox::HOME_TARGET;
        let its = May {
            writes: true,
            own: Some(true),
            sign_in: vec![format!("{home}/.own/auth.json")],
        };
        let none = Value::Null;
        for path in [
            format!("{home}/.own/auth.json"),
            format!("{home}/.own"),
            format!("{home}//.own/./auth.json"),
            format!("file://{home}/.own/auth.json"),
            format!("..{home}/.own/auth.json"),
            "~/.own/auth.json".to_owned(),
            "~".to_owned(),
            "/".to_owned(),
        ] {
            assert!(!may(&asked("read", &[&path], none.clone()), &its), "{path}");
            let named = serde_json::json!({ "file_path": path });
            assert!(!may(&asked("other", &[], named), &its), "{path}");
        }
        for path in ["src/lib.rs", "/workspace/src/../a", "~/.own/settings.json"] {
            assert!(may(&asked("read", &[path], none.clone()), &its), "{path}");
        }
        assert!(may(&asked("execute", &[], none.clone()), &its));
        assert!(!may(&asked("edit", &["/etc/motd"], none.clone()), &its));
        assert!(!may(&asked("edit", &["../out"], none.clone()), &its));
        assert!(may(&asked("edit", &["in"], none.clone()), &its));
        let reads = May {
            writes: false,
            own: Some(false),
            sign_in: Vec::new(),
        };
        assert!(!may(&asked("edit", &["in"], none.clone()), &reads));
        assert!(!may(&asked("execute", &[], none), &reads));
    }
}
