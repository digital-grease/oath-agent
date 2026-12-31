//! The browsers of a host's agents: each agent's own, started when it first opens a page.
//!
//! An agent has one for its own pages, on the loopback its commands share, and one for the web,
//! which reaches nothing of the first's ([`oath_execution::browser`]). It asks for a list of steps
//! (`browser`), done one after another and stopped at the first that cannot be
//! ([`oath_browser::work`]).
//!
//! # What is asked about
//!
//! Its own pages are nobody's to ask about. The sites of the web a list names are asked about
//! before any of it is done (`AgentsBrowser::needs`), as a command's are. Where a page it pressed
//! leads to another, the page is held while a call of the host's own asks (`browser.go`). A site stays
//! allowed while a tab is at it. Once its task holds private data, going to a site and doing
//! anything there is asked about again by each list, once for each site with what is to be done.
//!
//! A step that does something on a page of the web is a call of the host's own too (`browser.do`),
//! recorded before it is done, since what a site does of it cannot be done again unseen.
//!
//! # How long one is there
//!
//! Until its agent's work is over, or nobody has used it for the idle bound, or another agent's
//! needs its place. Its pages go with it, and the next list of steps is told that they did.

mod asked;
mod doing;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use oath_browser::address::Leads;
use oath_browser::reading::Meaning;
use oath_browser::state::NoFile;
use oath_browser::step::Step;
use oath_browser::work::{Browser as Pages, Stopped};
use oath_core::browser::{BrowserEndReason, BrowserRun};
use oath_core::event::{BrowserEnded, BrowserStarted, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{AgentId, BrowserId, ProcessId, SessionId, TaskId};
use oath_core::sandbox::BrowserPages;
use oath_core::time::Clock;
use oath_execution::browser::files::Files;
use oath_execution::capability::browser::Site;
use oath_execution::capability::filesystem::FilesystemCapability;
use oath_execution::capability::{Authorization, CapabilityContext};
use oath_execution::egress::{Loads, Told};
use oath_execution::sandbox::WorkspaceAccess;
use oath_execution::sandbox::shared::{Own, Shared};
use oath_execution::supervisor::{Elevated, Launch, ProcessSupervisor};
use oath_execution::{CapabilityError, CapabilityResult};
use oath_store::artifact::ArtifactStore;
use oath_store::{Database, EventWriter, StateMutation};
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::tools::Success;

pub(crate) use asked::{descriptor, doing, going, in_question, inner, only_reads, steps};
pub(crate) use doing::Ready;

use asked::leads;

/// The tool a list of steps is asked for by.
pub(crate) const TOOL: &str = "browser";
/// The host's own call that lets a browser go to a site.
pub(crate) const GO: &str = "browser.go";
/// The host's own call that does one step on a page of the web.
pub(crate) const DO: &str = "browser.do";

/// The folder of the state directory each browser's own is in.
const FOLDERS: &str = "browsers";

/// How long a list waits for a place among the browsers that run before it gives up.
const FOR_A_PLACE: Duration = Duration::from_secs(120);

/// How long one unused may be put out to make room for another's.
const MAY_MAKE_ROOM: Duration = Duration::from_secs(60);

/// `[browser]` in effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserSettings {
    /// The browser to run, where it is not the first found of those the host knows.
    pub executable: Option<PathBuf>,
    /// The most that run at once, all agents' together.
    pub max: usize,
    /// How long one nobody uses is kept.
    pub idle: Duration,
    /// Whether a page at a site its person said yes to may load what it needs from others.
    pub loads: bool,
}

impl Default for BrowserSettings {
    /// **Provisional**: six, for a few agents side by side with one or two each, on a machine
    /// that also builds; and half an hour, in which a person reads what an agent said and
    /// answers it.
    fn default() -> Self {
        Self {
            executable: None,
            max: 6,
            idle: Duration::from_secs(30 * 60),
            loads: true,
        }
    }
}

/// Every browser of a host. Cloned, it is the same.
#[derive(Debug, Clone)]
pub(crate) struct Browsers(Arc<Host>);

#[derive(Debug)]
struct Host {
    supervisor: Arc<ProcessSupervisor>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    artifacts: Arc<dyn ArtifactStore>,
    settings: BrowserSettings,
    /// What tells which things on a page mean what is looked for.
    meaning: Option<Arc<dyn Meaning>>,
    places: Arc<Semaphore>,
    /// Where the folder of each is that files are passed by; none where this host keeps none.
    folders: Option<PathBuf>,
    workers: Mutex<HashMap<Whose, Arc<Worker>>>,
    /// Whether what puts out the idle is at it.
    watched: AtomicBool,
}

/// What an agent's own pages are reached by.
#[derive(Debug, Clone)]
pub(crate) enum Loopback {
    /// An agent program's, made as it was set to work.
    Program(Shared),
    /// An agent's of this host's, made when one of its processes needs it; none where this host
    /// makes none.
    Agent(Option<Arc<Own>>),
}

/// The browsers of one agent, or of an agent program at work on a task, as its calls reach them.
#[derive(Debug, Clone)]
pub(crate) struct AgentsBrowser {
    pub(crate) browsers: Browsers,
    /// The folder it works in, which none of its browsers is shown.
    pub(crate) root: PathBuf,
    pub(crate) loopback: Loopback,
    /// What reads its project, as its other tools do.
    pub(crate) filesystem: Arc<dyn FilesystemCapability>,
    /// Whether it runs commands, which find in their `/tmp` what is kept of a page.
    pub(crate) runs_commands: bool,
}

/// How near things are by meaning, told by the vectors memory is searched with.
#[derive(Debug)]
struct ByEmbedding(Arc<dyn oath_inference::embedding::Embedder>);

impl Meaning for ByEmbedding {
    fn near(
        &self,
        query: String,
        these: Vec<String>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<f32>>> + Send>> {
        use oath_inference::embedding::EmbedPurpose;
        let embedder = Arc::clone(&self.0);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let looked_for = embedder.embed(&[query], EmbedPurpose::Query).ok()?.pop()?;
                let vectors = embedder.embed(&these, EmbedPurpose::Passage).ok()?;
                let long = |of: &[f32]| of.iter().map(|x| x * x).sum::<f32>().sqrt();
                let query = long(&looked_for);
                Some(
                    vectors
                        .iter()
                        .map(|vector| {
                            let along: f32 =
                                vector.iter().zip(&looked_for).map(|(a, b)| a * b).sum();
                            let both = long(vector) * query;
                            if both > 0.0 { along / both } else { 0.0 }
                        })
                        .collect(),
                )
            })
            .await
            .ok()
            .flatten()
        })
    }
}

/// An agent's project, as its own pages are given its files.
#[derive(Debug)]
struct ProjectFiles {
    filesystem: Arc<dyn FilesystemCapability>,
    /// What they are read under: the authority of the last call that opened one.
    under: Mutex<Option<Arc<Authorization>>>,
}

impl oath_browser::state::Project for ProjectFiles {
    fn file(
        &self,
        path: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<u8>, NoFile>> + Send>> {
        let filesystem = Arc::clone(&self.filesystem);
        let under = lock(&self.under).clone();
        Box::pin(async move {
            let Some(under) = under else {
                return Err(NoFile::None);
            };
            match filesystem.read_bytes_authorized(&under, &path).await {
                Ok(file) => Ok(file.bytes),
                Err(CapabilityError::NotAuthorized { .. }) => Err(NoFile::Kept(format!(
                    "{path} may hold a secret, and is not given to a page; open it with open_file \
                     and your person is asked"
                ))),
                Err(CapabilityError::NotFound { .. } | CapabilityError::Io { .. }) => {
                    Err(NoFile::None)
                }
                Err(error) => Err(NoFile::Kept(error.to_string())),
            }
        })
    }
}

/// Whose a browser is: an agent's, or its that an agent program at work on a task has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Whose {
    session: SessionId,
    agent: AgentId,
    program: Option<TaskId>,
}

/// One agent's browsers.
#[derive(Debug)]
struct Worker {
    /// Taken by the list of steps that is being done, so that two are not done into one another.
    list: tokio::sync::Mutex<()>,
    /// What a call's authority is judged by.
    known: Mutex<Known>,
    open: tokio::sync::Mutex<Open>,
    used: Mutex<Instant>,
    project: Arc<ProjectFiles>,
}

#[derive(Debug)]
struct Known {
    /// Which of its browsers steps are done in.
    here: BrowserPages,
    /// The process each of its browsers is, or will be.
    web: ProcessId,
    own: ProcessId,
    /// Where the one for the web may go.
    sites: Vec<Site>,
    /// Where of those its steps are done.
    at: Option<Site>,
    /// Those the list being done was authorized for.
    cleared: Vec<Site>,
    /// Whether one is being done.
    listing: bool,
    /// The files the step being done gives a page, where the browser finds them.
    given: Option<Vec<String>>,
}

impl Known {
    /// Browsers not started yet, each going to be the process `next` names.
    fn anew(here: BrowserPages, next: impl Fn() -> ProcessId) -> Self {
        Self {
            here,
            web: next(),
            own: next(),
            sites: Vec::new(),
            at: None,
            cleared: Vec::new(),
            listing: false,
            given: None,
        }
    }

    fn is_cleared(&self, host: &str) -> bool {
        self.cleared.iter().any(|site| site.holds(host))
    }
}

/// A list being done, and no longer once it is let go of, however it ended.
struct Listing<'a>(&'a Worker);

impl<'a> Listing<'a> {
    fn of(worker: &'a Worker, sites: Vec<Site>) -> Self {
        let mut known = lock(&worker.known);
        known.cleared = sites;
        known.listing = true;
        drop(known);
        Self(worker)
    }
}

impl Drop for Listing<'_> {
    fn drop(&mut self) {
        let mut known = lock(&self.0.known);
        known.cleared.clear();
        known.listing = false;
    }
}

/// What a list of steps is to be authorized for.
#[derive(Debug, Clone)]
pub(crate) struct Needs {
    /// The process its pages of the web are opened in.
    pub(crate) process: ProcessId,
    /// The sites it says it goes to, or does something at, each with whether its browser is
    /// there already.
    pub(crate) sites: Vec<(Site, bool)>,
    /// Whether it does more than open pages and read them.
    pub(crate) acts: bool,
    /// The files of the project it opens or gives a page.
    pub(crate) files: Vec<String>,
    /// Whether it opens any, whose page may ask for more, or loads a folder of the project's.
    pub(crate) folders: bool,
}

#[derive(Debug, Default)]
struct Open {
    own: Option<Live>,
    web: Option<Live>,
}

/// One that runs.
#[derive(Debug)]
struct Live {
    id: BrowserId,
    pages: Arc<Pages>,
    control: Arc<oath_execution::background::ChannelControl>,
    gateway: Told,
    /// Where each of its tabs was last recorded to be.
    at: HashMap<String, String>,
    /// The hosts its pages were recorded to have asked.
    hosts: Vec<String>,
    /// What it and this host pass files by.
    files: Arc<Files>,
    /// Whether it is held to the hosts its pages had, a script of the agent's having run in one.
    frozen: bool,
    _place: OwnedSemaphorePermit,
}

fn failed(detail: impl Into<String>) -> CapabilityError {
    CapabilityError::ProcessFailed {
        detail: detail.into(),
    }
}

fn invalid(detail: impl Into<String>) -> CapabilityError {
    CapabilityError::InvalidArguments {
        detail: detail.into(),
    }
}

impl Browsers {
    pub(crate) fn new(
        supervisor: Arc<ProcessSupervisor>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        artifacts: Arc<dyn ArtifactStore>,
        settings: BrowserSettings,
        state: Option<&std::path::Path>,
        embedder: Option<Arc<dyn oath_inference::embedding::Embedder>>,
    ) -> Self {
        let places = Arc::new(Semaphore::new(settings.max.max(1)));
        let folders = state.map(|state| state.join(FOLDERS)).filter(|folders| {
            match crate::session::private_folder(folders) {
                Ok(()) => {
                    oath_execution::sandbox::shared::Folder::sweep(folders);
                    true
                }
                Err(error) => {
                    tracing::warn!(%error, "no browser can be given a folder, so none is run");
                    false
                }
            }
        });
        Self(Arc::new(Host {
            supervisor,
            writer,
            clock,
            artifacts,
            settings,
            meaning: embedder.map(|embedder| Arc::new(ByEmbedding(embedder)) as Arc<dyn Meaning>),
            places,
            folders,
            workers: Mutex::default(),
            watched: AtomicBool::new(false),
        }))
    }

    /// Whether there is a browser here to run.
    pub(crate) fn is_there(&self) -> bool {
        self.0.settings.max > 0
            && self.0.folders.is_some()
            && self.0.supervisor.own_network().is_some()
            && oath_execution::browser::Browser::find(self.0.settings.executable.as_deref()).is_ok()
    }

    /// Tell a browser and its gateway where its pages may go.
    fn tell(&self, web: &Live, sites: &[Site]) -> CapabilityResult<()> {
        let (mut destinations, mut local) = (Vec::new(), Vec::new());
        for site in sites {
            let (web, own) = site.reaches(self.0.supervisor.own_network())?;
            destinations.extend(web);
            local.extend(own);
        }
        web.gateway.reach(destinations, local);
        web.pages
            .only(sites.iter().map(|site| site.name.clone()).collect());
        Ok(())
    }

    // ── Starting and ending ────────────────────────────────────────────────

    async fn start(
        &self,
        worker: &Worker,
        context: &CapabilityContext,
        root: &std::path::Path,
        loopback: &Loopback,
        pages: BrowserPages,
    ) -> CapabilityResult<Live> {
        let host = &self.0;
        let browser = oath_execution::browser::Browser::find(host.settings.executable.as_deref())
            .map_err(|why| failed(why.to_string()))?;
        let shared = match (pages, loopback) {
            (BrowserPages::Own, Loopback::Program(shared)) => Some(shared.clone()),
            (BrowserPages::Own, Loopback::Agent(Some(own))) => {
                Some(own.get().await.map_err(failed)?)
            }
            (BrowserPages::Own, Loopback::Agent(None)) => {
                return Err(failed(
                    "this host gives its agents' commands no loopback to share, so a browser \
                     could reach none of their servers",
                ));
            }
            _ => None,
        };
        let place = self.place().await?;
        let folders = host
            .folders
            .as_ref()
            .ok_or_else(|| failed("this host keeps no folder a browser could pass files by"))?;
        let (process_id, sites) = {
            let known = lock(&worker.known);
            match pages {
                BrowserPages::Own => (known.own, Vec::new()),
                _ => (known.web, known.sites.clone()),
            }
        };
        let files = Files::at(folders.join(process_id.to_string()))
            .map(Arc::new)
            .map_err(|error| failed(format!("a browser's folder could not be made: {error}")))?;
        let context = CapabilityContext {
            operation: None,
            ..*context
        };
        let mut channel = host
            .supervisor
            .start_extension(Launch {
                context: &context,
                access: WorkspaceAccess::Hidden,
                workspace_root: root,
                cwd: oath_execution::sandbox::HOME_TARGET.to_owned(),
                command: browser.command(pages),
                timeout: Duration::MAX,
                cancel: None,
                python_runtime: None,
                extensions: browser.mounts(),
                dispatch: None,
                protection: oath_execution::protected::Protection::fixed(),
                elevated: Elevated {
                    process_id: Some(process_id),
                    browser: Some(pages),
                    shared,
                    loads: match pages {
                        BrowserPages::Own => Loads::Nothing,
                        _ if host.settings.loads => Loads::Anything,
                        _ => Loads::Nothing,
                    },
                    files: Some(files.path().to_owned()),
                    ..Elevated::none()
                },
            })
            .await?;
        let gateway = channel
            .gateway
            .take()
            .ok_or_else(|| failed("the browser was given no gateway"))?;
        let control = Arc::clone(&channel.control);
        let (tabs, sites_of_its_own) = match pages {
            BrowserPages::Own => (
                "tab",
                ["localhost", "127.0.0.1", "::1"]
                    .map(str::to_owned)
                    .to_vec(),
            ),
            _ => ("web", Vec::new()),
        };
        let project = (pages == BrowserPages::Own)
            .then(|| Arc::clone(&worker.project) as Arc<dyn oath_browser::state::Project>);
        let opened = Pages::open(
            channel.stdout,
            channel.stdin,
            tabs,
            Some(sites_of_its_own),
            &Files::downloads(),
            project,
        )
        .await;
        let opened = match opened {
            Ok(opened) => opened.with_meaning(host.meaning.clone()),
            Err(why) => {
                control.stop();
                tracing::warn!(browser = %browser.label, said = %control.stderr_tail(2_000),
                               "a browser did not start");
                return Err(failed(format!("{} did not start: {why}", browser.label)));
            }
        };
        let live = Live {
            id: host.writer.ids().next(),
            pages: Arc::new(opened),
            control,
            gateway,
            at: HashMap::new(),
            hosts: Vec::new(),
            files,
            frozen: false,
            _place: place,
        };
        if pages != BrowserPages::Own {
            self.tell(&live, &sites)?;
        }
        let run = BrowserRun {
            id: live.id,
            session_id: context.session_id,
            agent_id: context.agent_id,
            task_id: context.task_id,
            pages,
            site: None,
            process_id,
            started_at: host.clock.now(),
            ended_at: None,
            end_reason: None,
        };
        let recorded = self.record(
            &context,
            DomainEvent::BrowserStarted(BrowserStarted { run: run.clone() }),
            vec![StateMutation::InsertBrowserRun(Box::new(run))],
        );
        if let Err(error) = recorded {
            live.control.stop();
            return Err(error);
        }
        self.watch_the_idle();
        Ok(live)
    }

    /// A place among the browsers that run, made where all are taken by ending the one nobody has
    /// used for longest.
    async fn place(&self) -> CapabilityResult<OwnedSemaphorePermit> {
        let places = &self.0.places;
        if let Ok(place) = Arc::clone(places).try_acquire_owned() {
            return Ok(place);
        }
        self.make_room().await;
        tokio::time::timeout(FOR_A_PLACE, Arc::clone(places).acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| {
                failed(format!(
                    "as many browsers are at work as this host runs at once, {}: try again when \
                     another agent is done with its, or its person raises `[browser] max`",
                    self.0.settings.max
                ))
            })
    }

    async fn make_room(&self) {
        let longest = {
            let workers = lock(&self.0.workers);
            workers
                .iter()
                .map(|(whose, worker)| (*lock(&worker.used), *whose, Arc::clone(worker)))
                .filter(|(used, ..)| used.elapsed() >= MAY_MAKE_ROOM)
                .min_by_key(|(used, ..)| *used)
        };
        if let Some((_, whose, worker)) = longest
            && let Ok(_nobody_is_at_it) = worker.list.try_lock()
        {
            self.end_of(whose, &worker, BrowserEndReason::Evicted).await;
        }
    }

    /// End those nobody uses, for as long as this host is there.
    fn watch_the_idle(&self) {
        if self.0.watched.swap(true, Ordering::SeqCst) {
            return;
        }
        let host: Weak<Host> = Arc::downgrade(&self.0);
        let idle = self.0.settings.idle;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(
                    idle.min(Duration::from_secs(60))
                        .max(Duration::from_millis(50)),
                )
                .await;
                let Some(host) = host.upgrade() else { return };
                let browsers = Self(host);
                let unused: Vec<_> = lock(&browsers.0.workers)
                    .iter()
                    .filter(|(_, worker)| lock(&worker.used).elapsed() >= idle)
                    .map(|(whose, worker)| (*whose, Arc::clone(worker)))
                    .collect();
                for (whose, worker) in unused {
                    if let Ok(_nobody_is_at_it) = worker.list.try_lock() {
                        browsers
                            .end_of(whose, &worker, BrowserEndReason::Idle)
                            .await;
                    }
                }
            }
        });
    }

    /// End those of `agent`, or of the program at work on the task `program` for it, its work
    /// over.
    pub(crate) async fn end(&self, session: SessionId, agent: AgentId, program: Option<TaskId>) {
        let whose = Whose {
            session,
            agent,
            program,
        };
        let worker = lock(&self.0.workers).remove(&whose);
        if let Some(worker) = worker {
            self.end_of(whose, &worker, BrowserEndReason::Finished)
                .await;
        }
    }

    /// End every one of `session`'s, or of the host's where none is named.
    pub(crate) async fn end_all(&self, session: Option<SessionId>, reason: BrowserEndReason) {
        let ended: Vec<_> = {
            let mut workers = lock(&self.0.workers);
            let whose: Vec<_> = workers
                .keys()
                .filter(|whose| session.is_none_or(|session| session == whose.session))
                .copied()
                .collect();
            whose
                .into_iter()
                .filter_map(|whose| Some((whose, workers.remove(&whose)?)))
                .collect()
        };
        for (whose, worker) in ended {
            self.end_of(whose, &worker, reason).await;
        }
    }

    async fn end_of(&self, whose: Whose, worker: &Worker, reason: BrowserEndReason) {
        let open = std::mem::take(&mut *worker.open.lock().await);
        for live in [open.own, open.web].into_iter().flatten() {
            self.close(whose.session, whose.agent, &live, reason).await;
        }
        self.anew(worker);
    }

    /// A browser started after this is another process, and is let go nowhere yet.
    fn anew(&self, worker: &Worker) {
        let next = || self.0.supervisor.next_process_id();
        let mut known = lock(&worker.known);
        *known = Known::anew(known.here, next);
    }

    async fn close(
        &self,
        session: SessionId,
        agent: AgentId,
        live: &Live,
        reason: BrowserEndReason,
    ) {
        live.pages.close().await;
        // It ends itself; one that does not is ended.
        let ended = tokio::time::timeout(Duration::from_secs(5), live.control.ended()).await;
        if ended.is_err() {
            live.control.stop();
            live.control.ended().await;
        }
        let event = NewEvent::builder(
            StreamRef::session(session),
            self.0.clock.now(),
            DomainEvent::BrowserEnded(BrowserEnded {
                browser_id: live.id,
                reason,
            }),
        )
        .session(session)
        .agent(agent)
        .build();
        let ended = StateMutation::EndBrowserRun {
            browser_id: live.id,
            reason,
        };
        if let Err(error) = self.0.writer.commit(event, vec![ended]) {
            tracing::warn!(%error, browser = %live.id, "a browser's end was not recorded");
        }
    }

    fn record(
        &self,
        context: &CapabilityContext,
        event: DomainEvent,
        mutations: Vec<StateMutation>,
    ) -> CapabilityResult<()> {
        let event = NewEvent::builder(
            StreamRef::session(context.session_id),
            self.0.clock.now(),
            event,
        )
        .principal(context.principal_id)
        .session(context.session_id)
        .agent(context.agent_id)
        .task(context.task_id)
        .build();
        self.0
            .writer
            .commit(event, mutations)
            .map(|_| ())
            .map_err(CapabilityError::Storage)
    }
}

impl AgentsBrowser {
    fn whose(&self, context: &CapabilityContext) -> Whose {
        Whose {
            session: context.session_id,
            agent: context.agent_id,
            program: matches!(self.loopback, Loopback::Program(_)).then_some(context.task_id),
        }
    }

    /// End them, the work they were for over.
    pub(crate) async fn end(&self, context: &CapabilityContext) {
        let whose = self.whose(context);
        self.browsers
            .end(whose.session, whose.agent, whose.program)
            .await;
    }

    /// Whether there is one here to run.
    pub(crate) fn is_there(&self) -> bool {
        self.browsers.is_there()
    }

    fn worker(&self, context: &CapabilityContext) -> Arc<Worker> {
        let host = &self.browsers.0;
        let next = || host.supervisor.next_process_id();
        Arc::clone(
            lock(&host.workers)
                .entry(self.whose(context))
                .or_insert_with(|| {
                    Arc::new(Worker {
                        list: tokio::sync::Mutex::default(),
                        known: Mutex::new(Known::anew(BrowserPages::Own, next)),
                        open: tokio::sync::Mutex::default(),
                        used: Mutex::new(Instant::now()),
                        project: Arc::new(ProjectFiles {
                            filesystem: Arc::clone(&self.filesystem),
                            under: Mutex::default(),
                        }),
                    })
                }),
        )
    }

    /// What `steps` are to be authorized for, done by `context`'s agent.
    ///
    /// # Errors
    ///
    /// Why one of them goes nowhere it could.
    pub(crate) fn needs(
        &self,
        context: &CapabilityContext,
        steps: &[(Step, Value)],
    ) -> CapabilityResult<Needs> {
        let worker = self.worker(context);
        let known = lock(&worker.known);
        let mut sites: Vec<(Site, bool)> = Vec::new();
        let mut add = |site: Site| {
            if !sites.iter().any(|(known, _)| *known == site) {
                let there = known.sites.contains(&site);
                sites.push((site, there));
            }
        };
        // Where it is as it begins, until the list says where it goes.
        let mut at = known.at.clone().filter(|_| known.here == BrowserPages::Web);
        for (index, (step, _)) in steps.iter().enumerate() {
            let to = leads(step).map_err(|why| invalid(format!("step {}: {why}", index + 1)))?;
            if let Some(to) = to {
                at = None;
                if to.leads == Leads::Web {
                    add(Site::of(&to.host, to.port).map_err(invalid)?);
                }
            } else if matches!(
                step,
                Step::SwitchTab { .. } | Step::CloseTab { .. } | Step::OpenFile { .. }
            ) {
                at = None;
            } else if step.acts()
                && let Some(at) = at.take()
            {
                add(at);
            }
        }
        let mut files = Vec::new();
        for (step, _) in steps {
            match step {
                Step::OpenFile { path } => files.push(path.clone()),
                Step::FileUpload { paths, .. } => files.extend(paths.iter().cloned()),
                Step::Emulate { device } => {
                    files.extend(device.camera.iter().chain(&device.microphone).cloned());
                }
                _ => {}
            }
        }
        Ok(Needs {
            process: known.web,
            sites,
            acts: steps.iter().any(|(step, _)| step.acts()),
            files,
            folders: steps.iter().any(|(step, _)| {
                matches!(step, Step::OpenFile { .. } | Step::LoadExtension { .. })
            }),
        })
    }

    /// What going to `site` is to be authorized for.
    pub(crate) fn needs_to_go(&self, context: &CapabilityContext, site: &Site) -> Needs {
        let worker = self.worker(context);
        let known = lock(&worker.known);
        Needs {
            process: known.web,
            sites: vec![(site.clone(), known.sites.contains(site))],
            acts: false,
            files: Vec::new(),
            folders: false,
        }
    }

    /// What a step on the page of the web `context`'s agent is at is to be authorized for: the
    /// site too, where the list it is in was not.
    ///
    /// # Errors
    ///
    /// Where it is at none.
    pub(crate) fn needs_to_do(&self, context: &CapabilityContext) -> CapabilityResult<Needs> {
        let worker = self.worker(context);
        let known = lock(&worker.known);
        let at = known
            .at
            .clone()
            .filter(|_| known.here == BrowserPages::Web)
            .ok_or_else(|| invalid("its browser is at no site of the web"))?;
        Ok(Needs {
            process: known.web,
            sites: if known.cleared.contains(&at) {
                Vec::new()
            } else {
                vec![(at, true)]
            },
            acts: true,
            files: Vec::new(),
            folders: false,
        })
    }

    /// Let `context`'s agent's browser for the web go to `site`, and to those its tabs are at and
    /// no other.
    pub(crate) async fn let_go_to(
        &self,
        context: &CapabilityContext,
        site: Site,
    ) -> CapabilityResult<Success> {
        let worker = self.worker(context);
        let open = worker.open.lock().await;
        let hosts = open
            .web
            .as_ref()
            .map(|web| web.pages.tabs_at())
            .unwrap_or_default();
        let sites = {
            let mut known = lock(&worker.known);
            known
                .sites
                .retain(|known| *known != site && hosts.iter().any(|host| known.holds(host)));
            known.sites.push(site.clone());
            if known.listing && !known.cleared.contains(&site) {
                known.cleared.push(site.clone());
            }
            known.sites.clone()
        };
        if let Some(web) = &open.web {
            self.browsers.tell(web, &sites)?;
        }
        Ok(Success::text(format!(
            "the browser may go to {}",
            site.name
        )))
    }

    /// Do one step on `context`'s agent's page of the web, marked as sent by `mark` before it is.
    ///
    /// # Errors
    ///
    /// Why it was not done, or that it is not known whether it was.
    pub(crate) async fn do_one(
        &self,
        context: &CapabilityContext,
        step: &Step,
        mark: &mut dyn oath_execution::DispatchMark,
        stop: Option<watch::Receiver<bool>>,
    ) -> CapabilityResult<Success> {
        let worker = self.worker(context);
        let pages = {
            let open = worker.open.lock().await;
            open.web.as_ref().map(|web| Arc::clone(&web.pages))
        };
        let pages = pages.ok_or_else(|| invalid("its browser is at no page of the web"))?;
        // The files it gives are where the list put them for the browser.
        let given = lock(&worker.known).given.take();
        let step = match (step, given) {
            (Step::FileUpload { reference, .. }, Some(paths)) => &Step::FileUpload {
                reference: reference.clone(),
                paths,
            },
            (Step::FileUpload { .. }, None) => {
                return Err(invalid("files are given to a page by a list of steps"));
            }
            (step, _) => step,
        };
        mark.dispatched(Vec::new())?;
        let unknown = |why: &str| {
            Err(CapabilityError::Interrupted {
                detail: format!("{why} as it was done; what the site made of it is not known"),
            })
        };
        let came = tokio::select! {
            came = pages.step(step) => came,
            () = stopped(stop) => return unknown("it was stopped"),
        };
        let (told, leads, of_the_page) = match came {
            Ok(done) => (done.told, None, done.from_the_page),
            Err(Stopped::Leads(to)) => (String::new(), Some(to.text), false),
            Err(Stopped::Said(why)) => return Err(failed(why)),
            Err(Stopped::Gone) => return unknown("the browser ended"),
        };
        let text = match &leads {
            Some(to) => format!("done; it leads to {to}"),
            None => told.clone(),
        };
        Ok(Success::text(text)
            .with_value(&json!({ "told": told, "leads": leads, "of_the_page": of_the_page })))
    }
}

/// Record that every browser a host before this one left running is gone.
///
/// # Errors
///
/// The store's error.
pub(crate) fn recover(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    cause: &oath_store::DeferredCause,
) -> oath_store::StoreResult<usize> {
    let left = oath_store::repository::browser::list_running(&db.reader()?)?;
    let count = left.len();
    for run in left {
        let reason = BrowserEndReason::HostLost;
        let event = NewEvent::builder(
            StreamRef::session(run.session_id),
            clock.now(),
            DomainEvent::BrowserEnded(BrowserEnded {
                browser_id: run.id,
                reason,
            }),
        )
        .session(run.session_id)
        .agent(run.agent_id);
        writer.commit(
            match cause.id()? {
                Some(cause) => event.caused_by(cause),
                None => event,
            }
            .build(),
            vec![StateMutation::EndBrowserRun {
                browser_id: run.id,
                reason,
            }],
        )?;
    }
    Ok(count)
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// When `stop` says so; never, where there is none.
async fn stopped(stop: Option<watch::Receiver<bool>>) {
    if let Some(mut stop) = stop
        && stop.wait_for(|stop| *stop).await.is_ok()
    {
        return;
    }
    std::future::pending().await
}
