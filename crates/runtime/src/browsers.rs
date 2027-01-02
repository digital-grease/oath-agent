//! The browsers of a host's agents: each agent's own, started when it first opens a page.
//!
//! An agent has one for its own pages, on the loopback its commands share, one for the web, which
//! reaches nothing of the first's ([`oath_execution::browser`]), and one for the machines of its
//! person's own network, which no page of the web reaches either. It asks for a list of steps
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
mod hands;
mod signing_in;
mod sites;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use oath_browser::address::Leads;
use oath_browser::reading::Meaning;
use oath_browser::state::NoFile;
use oath_browser::step::Step;
use oath_browser::work::{Browser as Pages, Said, Stopped};
use oath_core::browser::{BrowserEndReason, BrowserRun};
use oath_core::event::{BrowserEnded, BrowserStarted, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{AgentId, BrowserId, ProcessId, SessionId, TaskId};
use oath_core::sandbox::BrowserPages;
use oath_core::time::Clock;
use oath_execution::account::StoreError;
use oath_execution::browser::files::Files;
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
use tokio::sync::watch;

use crate::held::{Held, Places, Taken};
use crate::tools::Success;

pub(crate) use asked::{
    Caller, Compared, Sent, as_them_at, descriptor, doing, going, in_question, inner, only_reads,
    reaching, sending, steps, trusting,
};
pub(crate) use doing::Ready;
pub use hands::{AtWork, GivenBack, Look, NotDone};
pub use oath_browser::keeps::Keeps;
pub use oath_execution::browser::{Browser, allow};
pub use oath_execution::capability::browser::Site;
pub use oath_execution::sandbox::environment::{BrowserStanding, browser_standing};
pub use signing_in::{SigningIn, SigningInUnseen, there_is_a_screen};
pub use sites::{SITE_SIGN_INS, SignedInSite, Sites, machines_of, site_named, went_through};

use asked::leads;

/// The tool a list of steps is asked for by.
pub(crate) const TOOL: &str = "browser";
/// The host's own call that lets a browser go to a site.
pub(crate) const GO: &str = "browser.go";
/// The host's own call that does one step on a page of the web.
pub(crate) const DO: &str = "browser.do";
/// The host's own call that sends what a page would, where its person is signed in.
pub(crate) const SEND: &str = "browser.send";
/// That a page of the agent's own asks others than its own servers for something.
pub(crate) const REACH: &str = "browser.reach";
/// That a machine is trusted by the certificate it made itself.
pub(crate) const TRUST: &str = "browser.trust";

/// Whether `tool` is one the host asks itself as a list of steps is done.
pub(crate) fn is_the_hosts_own(tool: &str) -> bool {
    matches!(tool, GO | DO | SEND | REACH | TRUST)
}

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

/// The browser `settings` name, or the first found of those this host knows.
///
/// # Errors
///
/// That there is none, and what to do about it.
pub fn found(
    settings: &BrowserSettings,
) -> Result<oath_execution::browser::Browser, oath_execution::browser::NoBrowser> {
    oath_execution::browser::Browser::find(settings.executable.as_deref())
}

/// Every browser of a host. Cloned, it is the same.
#[derive(Debug, Clone)]
pub struct Browsers(Arc<Host>);

#[derive(Debug)]
struct Host {
    supervisor: Arc<ProcessSupervisor>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    artifacts: Arc<dyn ArtifactStore>,
    held: Held,
    /// What tells which things on a page mean what is looked for.
    meaning: oath_execution::held::Held<Option<Arc<dyn Meaning>>>,
    /// The sites its person signed in to for their agents; none where this host keeps none.
    sites: Option<Sites>,
    places: Arc<Places>,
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

fn by_meaning(
    embedder: Option<Arc<dyn oath_inference::embedding::Embedder>>,
) -> Option<Arc<dyn Meaning>> {
    embedder.map(|embedder| Arc::new(ByEmbedding(embedder)) as Arc<dyn Meaning>)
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
    /// Held while a step is done, and by its person while they have one of them.
    step: Arc<tokio::sync::Mutex<()>>,
    /// Its person, where they have one of them.
    hands: Mutex<Option<hands::InHands>>,
    /// How often one was given back.
    given_back: std::sync::atomic::AtomicU64,
    /// The step that is being done, in words.
    doing: Mutex<Option<String>>,
    /// What the next list is to be told of what became of them since the last.
    news: Mutex<Vec<String>>,
    /// Its project, where it has one.
    project: Option<Arc<ProjectFiles>>,
}

#[derive(Debug)]
struct Known {
    /// Which of its browsers steps are done in.
    here: BrowserPages,
    /// Which somebody is being asked about what its page would send, which need not be that one.
    asks_of: Option<BrowserPages>,
    /// The process each of its browsers is, or will be.
    web: ProcessId,
    near: ProcessId,
    own: ProcessId,
    /// And each its person is signed in with, by its site.
    signed_in: HashMap<String, ProcessId>,
    /// Those of these its person gave it by their own hand, having typed there.
    handed_over: std::collections::HashSet<String>,
    /// Where else each of these goes, as it runs.
    with_it: HashMap<String, Handed>,
    /// The site of these steps are done at, or were last.
    as_them_at: Option<Site>,
    /// Where the one for the web may go, and the one for its person's own machines.
    sites: Vec<Site>,
    /// Whom the agent's own pages were let ask.
    own_reaches: Vec<Site>,
    /// Where of those its steps are done.
    at: Option<Site>,
    /// Those the list being done was authorized for.
    cleared: Vec<Site>,
    /// Whether one is being done.
    listing: bool,
    /// The files the step being done gives a page, where the browser finds them.
    given: Option<Vec<String>>,
}

/// Where a browser goes that a person is signed in to a site with, beside that.
#[derive(Debug, Clone, Default)]
struct Handed {
    /// The other sites they signed in through, or typed at.
    with: Vec<String>,
    /// Where the machines of their own network among these are, each with its port.
    machines: Vec<String>,
}

impl Worker {
    fn new(known: Known, project: Option<Arc<ProjectFiles>>) -> Self {
        Self {
            list: tokio::sync::Mutex::default(),
            known: Mutex::new(known),
            open: tokio::sync::Mutex::default(),
            used: Mutex::new(Instant::now()),
            step: Arc::default(),
            hands: Mutex::default(),
            given_back: std::sync::atomic::AtomicU64::new(0),
            doing: Mutex::default(),
            news: Mutex::default(),
            project,
        }
    }
}

impl Known {
    /// Browsers not started yet, each going to be the process `next` names.
    fn anew(here: BrowserPages, next: impl Fn() -> ProcessId) -> Self {
        Self {
            here,
            asks_of: None,
            web: next(),
            near: next(),
            own: next(),
            signed_in: HashMap::new(),
            handed_over: std::collections::HashSet::new(),
            with_it: HashMap::new(),
            as_them_at: None,
            sites: Vec::new(),
            own_reaches: Vec::new(),
            at: None,
            cleared: Vec::new(),
            listing: false,
            given: None,
        }
    }

    /// The process its browser for `which` pages is, or will be: `next` where none was named for
    /// the site its person is signed in to.
    fn process(&mut self, which: BrowserPages, next: impl Fn() -> ProcessId) -> ProcessId {
        match which {
            BrowserPages::Own => self.own,
            BrowserPages::Web => self.web,
            BrowserPages::Near => self.near,
            BrowserPages::SignedIn => {
                let site = self.as_them_at.as_ref().map_or("", |at| at.name.as_str());
                *self.signed_in.entry(site.to_owned()).or_insert_with(next)
            }
        }
    }

    /// The browser for `which` pages ended, and the next is another process.
    fn is_another(&mut self, which: BrowserPages, process: ProcessId) {
        match which {
            BrowserPages::Own => self.own = process,
            BrowserPages::Web => self.web = process,
            BrowserPages::Near => self.near = process,
            BrowserPages::SignedIn => {
                if let Some(site) = &self.as_them_at {
                    self.signed_in.insert(site.name.clone(), process);
                }
            }
        }
    }

    /// The process of the browser that goes to `site`.
    fn goes_to(&self, site: &Site) -> ProcessId {
        if site.is_near() { self.near } else { self.web }
    }

    /// Where of these the browser for `which` pages may go.
    fn sites_of(&self, which: BrowserPages) -> Vec<Site> {
        let of = |site: &&Site| goes_to(site) == which;
        self.sites.iter().filter(of).cloned().collect()
    }

    /// The browser its person was signed in to `site` with is no more, and what was known of it.
    fn is_gone_from(&mut self, site: &str) {
        self.signed_in.remove(site);
        self.handed_over.remove(site);
        self.with_it.remove(site);
    }

    fn is_cleared(&self, host: &str) -> bool {
        self.cleared.iter().any(|site| site.holds(host))
    }
}

/// A list being done, and no longer once it is let go of, however it ended.
struct Listing<'a>(&'a Worker, Option<BrowserPages>);

impl<'a> Listing<'a> {
    /// One of `worker`'s, let go to `sites`, or done `as_them_at` a site in the browser its person
    /// is signed in to that with: the next to say nothing of that goes on where the one before this
    /// was.
    fn of(worker: &'a Worker, sites: Vec<Site>, as_them_at: Option<Site>) -> Self {
        let mut known = lock(&worker.known);
        known.cleared = sites;
        known.listing = true;
        known.asks_of = None;
        let was = as_them_at
            .is_some()
            .then(|| std::mem::replace(&mut known.here, BrowserPages::SignedIn));
        if as_them_at.is_some() {
            known.as_them_at = as_them_at;
        }
        drop(known);
        Self(worker, was)
    }
}

impl Drop for Listing<'_> {
    fn drop(&mut self) {
        let mut known = lock(&self.0.known);
        known.cleared.clear();
        known.listing = false;
        if let Some(was) = self.1 {
            known.here = was;
        }
    }
}

/// `site`, where its person is signed in, and those `with` it that are of its kind: no browser has
/// both sites of the web and machines of their own network, which are where `machines` says.
fn with_those(site: &Site, with: &[String], machines: &[String]) -> Vec<Site> {
    let others = with
        .iter()
        .filter_map(|other| sites::as_signed_in(other, machines).ok())
        .filter(|other| other.is_near() == site.is_near());
    std::iter::once(site.clone()).chain(others).collect()
}

/// Which browser goes to `site`.
const fn goes_to(site: &Site) -> BrowserPages {
    if site.is_near() {
        BrowserPages::Near
    } else {
        BrowserPages::Web
    }
}

/// Whether the browser for `which` pages is at a site, where nobody is signed in with it.
const fn is_at_sites(which: BrowserPages) -> bool {
    matches!(which, BrowserPages::Web | BrowserPages::Near)
}

/// What a list of steps is to be authorized for.
#[derive(Debug, Clone)]
pub(crate) struct Needs {
    /// The process of the site its person is signed in to, where it is done there, or that its pages
    /// of the web are opened in.
    pub(crate) process: ProcessId,
    /// That site, where it is done as them.
    pub(crate) as_them_at: Option<Site>,
    /// Whether they gave it over there themselves, by their own hand.
    pub(crate) was_given: bool,
    /// The sites it says it goes to, or does something at, each with whether its browser is
    /// there already, and which process that is.
    pub(crate) sites: Vec<(Site, bool, ProcessId)>,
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
    near: Option<Live>,
    /// Those its person is signed in with, by site.
    signed_in: HashMap<String, Live>,
}

impl Open {
    /// Whether none of them runs.
    fn is_empty(&self) -> bool {
        self.own.is_none() && self.web.is_none() && self.near.is_none() && self.signed_in.is_empty()
    }

    /// The one for `which` pages, at `site` where its person is signed in with it.
    fn of(&self, which: BrowserPages, site: Option<&str>) -> Option<&Live> {
        match which {
            BrowserPages::Own => self.own.as_ref(),
            BrowserPages::Web => self.web.as_ref(),
            BrowserPages::Near => self.near.as_ref(),
            BrowserPages::SignedIn => self.signed_in.get(site?),
        }
    }

    fn take(&mut self, which: BrowserPages, site: Option<&str>) -> Option<Live> {
        match which {
            BrowserPages::Own => self.own.take(),
            BrowserPages::Web => self.web.take(),
            BrowserPages::Near => self.near.take(),
            BrowserPages::SignedIn => self.signed_in.remove(site?),
        }
    }

    /// Those that are at sites, where nobody is signed in with them.
    fn at_sites(&mut self) -> impl Iterator<Item = (BrowserPages, &mut Live)> {
        let web = (self.web.as_mut()).map(|live| (BrowserPages::Web, live));
        let near = (self.near.as_mut()).map(|live| (BrowserPages::Near, live));
        web.into_iter().chain(near)
    }

    fn put(&mut self, which: BrowserPages, site: Option<&Site>, live: Live) {
        match (which, site) {
            (BrowserPages::Own, _) => self.own = Some(live),
            (BrowserPages::Web, _) => self.web = Some(live),
            (BrowserPages::Near, _) => self.near = Some(live),
            (BrowserPages::SignedIn, site) => {
                let name = site.map(|site| site.name.clone()).unwrap_or_default();
                self.signed_in.insert(name, live);
            }
        }
    }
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
    /// The sign-in it has, where its person is signed in with it.
    taken: Option<sites::Taken>,
    _place: Taken,
}

/// End one that is still there, and return once nothing of it is: its sandbox, its gateway and what
/// was recorded of its end.
async fn gone(control: &oath_execution::background::ChannelControl) {
    control.stop();
    control.ended().await;
}

/// Why a browser did not start, by what its host saw and all the browser `said`: and, where that is
/// a rule of this system's, what its person does about it, which an agent can tell them.
async fn why_not_started(why: &str, said: &str) -> String {
    use oath_execution::browser::NO_SANDBOX_OF_ITS_OWN;
    let Some(reason) = oath_execution::browser::why_not_started(said) else {
        return why.to_owned();
    };
    if reason == NO_SANDBOX_OF_ITS_OWN && browser_standing().await == Ok(BrowserStanding::Held) {
        return format!(
            "{why}: {reason}: {}. Its person can let it: {}",
            allow::HELD,
            allow::TO_LET_IT
        );
    }
    format!("{why}: {reason}")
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
        config: &crate::config::RuntimeConfig,
        embedder: Option<Arc<dyn oath_inference::embedding::Embedder>>,
    ) -> Self {
        let held = config.held.clone();
        let sites = config.sites.clone();
        let places = Places::new(held.clone(), |held| held.browser.max);
        // What a command that was killed as somebody signed in left holds what it was signed in by.
        if let Some(state) = config.state_dir.as_deref() {
            oath_execution::sandbox::shared::Folder::sweep(&state.join(signing_in::PROFILES));
        }
        let folders = config
            .state_dir
            .as_deref()
            .map(|state| state.join(FOLDERS))
            .filter(|folders| match crate::session::private_folder(folders) {
                Ok(()) => {
                    oath_execution::sandbox::shared::Folder::sweep(folders);
                    true
                }
                Err(error) => {
                    tracing::warn!(%error, "no browser can be given a folder, so none is run");
                    false
                }
            });
        Self(Arc::new(Host {
            supervisor,
            writer,
            clock,
            artifacts,
            held,
            meaning: oath_execution::held::Held::new(by_meaning(embedder)),
            sites,
            places,
            folders,
            workers: Mutex::default(),
            watched: AtomicBool::new(false),
        }))
    }

    /// Look through pages by what `embedder` says from now on, or by words alone.
    pub(crate) fn take_meaning(
        &self,
        embedder: Option<Arc<dyn oath_inference::embedding::Embedder>>,
    ) {
        self.0.meaning.take(by_meaning(embedder));
    }

    /// Whether there is a browser here to run.
    pub(crate) fn is_there(&self) -> bool {
        self.0.held.now().browser.max > 0
            && self.0.folders.is_some()
            && self.0.supervisor.own_network().is_some()
            && oath_execution::browser::Browser::find(
                self.0.held.now().browser.executable.as_deref(),
            )
            .is_ok()
    }

    /// The other sites its person signed in to `site` through, which its pages may send them on to.
    pub(crate) fn signed_in_through(&self, site: &str) -> Vec<String> {
        (self.0.sites.as_ref())
            .and_then(|sites| sites.get(site).ok().flatten())
            .map(|kept| kept.with)
            .unwrap_or_default()
    }

    /// The sites its person is signed in to for their agents, by name.
    pub(crate) fn signed_in_to(&self) -> Vec<String> {
        let Some(sites) = &self.0.sites else {
            return Vec::new();
        };
        match sites.list() {
            Ok(all) => all.into_iter().map(|one| one.site).collect(),
            Err(error) => {
                tracing::warn!(%error, "the sites its person signed in to could not be read");
                Vec::new()
            }
        }
    }

    /// Take the sign-in to `site` for a browser about to start, from one that nobody has used for
    /// a while where that has it.
    async fn take(&self, own: &Worker, site: &str) -> CapabilityResult<sites::Taken> {
        let sites = (self.0.sites.as_ref())
            .ok_or_else(|| failed("this host keeps no sign-in to a site"))?;
        let why = |error: StoreError| match error {
            StoreError::Unknown(_) | StoreError::SignedOut(_) => failed(format!(
                "its person is not signed in to {site} for their agents: ask them to run \
                 `oath browser sign-in {site}`"
            )),
            error => failed(format!("the sign-in to {site} could not be used: {error}")),
        };
        match sites.take(site) {
            Err(StoreError::Busy(_)) => {}
            other => return other.map_err(why),
        }
        let has_it = {
            let workers = lock(&self.0.workers);
            workers
                .iter()
                .find(|(_, worker)| {
                    if std::ptr::eq(Arc::as_ptr(worker), own) {
                        return false;
                    }
                    // One that is at something may be at this.
                    worker.open.try_lock().map_or_else(
                        |_| lock(&worker.known).signed_in.contains_key(site),
                        |open| open.signed_in.contains_key(site),
                    )
                })
                .map(|(whose, worker)| (*whose, Arc::clone(worker)))
        };
        let Some((whose, worker)) = has_it else {
            return Err(failed(format!(
                "another oath on this computer is at {site} as its person, and one browser is at a \
                 time; try again when it is done"
            )));
        };
        let unused = lock(&worker.used).elapsed();
        if unused >= MAY_MAKE_ROOM
            && let Ok(_nobody_is_at_it) = worker.list.try_lock()
        {
            let live = worker.open.lock().await.signed_in.remove(site);
            if let Some(live) = live {
                self.close(whose.session, whose.agent, live, BrowserEndReason::Evicted)
                    .await;
            }
            lock(&worker.known).is_gone_from(site);
            return sites.take(site).map_err(why);
        }
        Err(failed(format!(
            "agent {} is at {site} as its person, and one browser is at a time; try again when it \
             is done",
            whose.agent
        )))
    }

    /// Keep what a site gave the browser its person is signed in with since, as it is now.
    async fn renew(&self, live: &mut Live) {
        let (Some(taken), Some(sites)) = (&mut live.taken, &self.0.sites) else {
            return;
        };
        if live.pages.is_gone() {
            return;
        }
        let now = match live.pages.keeps(&taken.keeps).await {
            Ok(now) => now,
            Err(error) => {
                tracing::warn!(%error, "what a site keeps of its person was not read");
                return;
            }
        };
        if let Err(error) = sites.renew(taken, now, self.0.clock.now()) {
            tracing::warn!(%error, "what a site keeps of its person was not kept");
        }
    }

    /// Tell a browser and its gateway where its pages may go.
    fn tell(&self, web: &Live, sites: &[Site]) -> CapabilityResult<()> {
        self.reach(web, sites)?;
        web.pages
            .only(sites.iter().map(|site| site.name.clone()).collect());
        Ok(())
    }

    /// The same, the machines of their own network among these being looked for first where it is
    /// not known where they are.
    async fn reach_found(&self, live: &Live, sites: &[Site]) -> CapabilityResult<()> {
        if let Some(own) = self.0.supervisor.own_network() {
            for site in sites {
                if let Err(CapabilityError::NamesToFind { names }) = site.reaches(Some(own)) {
                    own.find(&names).await;
                }
            }
        }
        self.reach(live, sites)
    }

    /// What is known of where `worker`'s person is signed in at the site called `name`: the others
    /// they are with it, and where the machines of their own network among these are.
    fn signed_in_with(&self, worker: &Worker, name: &str) -> Handed {
        let runs = lock(&worker.known).with_it.get(name).cloned();
        runs.unwrap_or_else(|| {
            let kept = self.0.sites.as_ref();
            let kept = kept.and_then(|sites| sites.get(name).ok().flatten());
            kept.map_or_else(Handed::default, |kept| Handed {
                with: kept.with,
                machines: kept.machines,
            })
        })
    }

    /// Let the browser `worker`'s person is signed in to `site` with go there, and to those it is
    /// signed in through: a list may name another port of a machine than it was at.
    async fn go_on_at(&self, worker: &Worker, site: &Site) -> CapabilityResult<()> {
        let handed = self.signed_in_with(worker, &site.name);
        let sites = with_those(site, &handed.with, &handed.machines);
        match worker.open.lock().await.signed_in.get(&site.name) {
            Some(live) => self.reach_found(live, &sites).await,
            None => Ok(()),
        }
    }

    /// Tell a browser's gateway where it may go.
    fn reach(&self, web: &Live, sites: &[Site]) -> CapabilityResult<()> {
        let (mut destinations, mut local) = (Vec::new(), Vec::new());
        for site in sites {
            let (web, own) = site.reaches(self.0.supervisor.own_network())?;
            destinations.extend(web);
            local.extend(own);
        }
        web.gateway.reach(destinations, local);
        Ok(())
    }

    /// Have the pages of `worker`'s agent's own ask about everybody they were let ask before.
    async fn asks_whom_again(&self, worker: &Worker) {
        lock(&worker.known).own_reaches.clear();
        if let Some(own) = &worker.open.lock().await.own {
            own.pages.reaches_nobody();
            let _ = self.reach(own, &[]);
        }
    }

    // ── Starting and ending ────────────────────────────────────────────────

    async fn start(
        &self,
        worker: &Worker,
        context: &CapabilityContext,
        root: &std::path::Path,
        loopback: &Loopback,
        pages: BrowserPages,
        place: Taken,
    ) -> CapabilityResult<Live> {
        let host = &self.0;
        let browser =
            oath_execution::browser::Browser::find(host.held.now().browser.executable.as_deref())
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
        let taken = match (pages, lock(&worker.known).as_them_at.clone()) {
            (BrowserPages::SignedIn, Some(site)) => Some((site.name.clone(), site)),
            (BrowserPages::SignedIn, None) => {
                return Err(failed("no site was named to be signed in at"));
            }
            _ => None,
        };
        let taken = match taken {
            Some((name, site)) => Some((site, self.take(worker, &name).await?)),
            None => None,
        };
        let folders = host
            .folders
            .as_ref()
            .ok_or_else(|| failed("this host keeps no folder a browser could pass files by"))?;
        let (process_id, sites) = {
            let mut known = lock(&worker.known);
            let sites = match (pages, &taken) {
                (BrowserPages::Web | BrowserPages::Near, _) => known.sites_of(pages),
                (_, Some((site, taken))) => {
                    with_those(site, &taken.record.with, &taken.record.machines)
                }
                _ => Vec::new(),
            };
            let process = known.process(pages, || host.supervisor.next_process_id());
            (process, sites)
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
                        _ if host.held.now().browser.loads => Loads::Anything,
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
        let theirs = match pages {
            BrowserPages::Own => oath_browser::state::Whose::Own,
            BrowserPages::Web => oath_browser::state::Whose::Web,
            BrowserPages::Near => oath_browser::state::Whose::Near,
            BrowserPages::SignedIn => oath_browser::state::Whose::Theirs,
        };
        let project = worker
            .project
            .clone()
            .filter(|_| pages == BrowserPages::Own)
            .map(|project| project as Arc<dyn oath_browser::state::Project>);
        let opened = Pages::open(
            channel.stdout,
            channel.stdin,
            Some(theirs),
            &Files::downloads(),
            project,
        )
        .await;
        let opened = match opened {
            Ok(opened) => opened.with_meaning(host.meaning.now()),
            Err(why) => {
                gone(&control).await;
                let said = control.stderr_tail(oath_execution::background::MAX_READ_BYTES);
                let why = why_not_started(&why.to_string(), &said).await;
                tracing::warn!(browser = %browser.label, %why, "a browser did not start");
                return Err(failed(format!("{} did not start: {why}", browser.label)));
            }
        };
        if !browser.gives_files() {
            opened.remark(format!(
                "this browser is {}, which gives an agent none of the files its pages offer: what \
                 would download one does nothing here",
                browser.label
            ));
        }
        let (as_them_at, taken) = match taken {
            Some((site, taken)) => {
                let signed_in = opened
                    .sign_in(&site.name, &taken.record.with, &taken.keeps)
                    .await;
                if let Err(why) = signed_in {
                    gone(&control).await;
                    return Err(failed(format!(
                        "the browser could not be signed in to {}: {why}",
                        site.name
                    )));
                }
                (Some(site.name), Some(taken))
            }
            None => (None, None),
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
            taken,
            _place: place,
        };
        let let_there = match pages {
            BrowserPages::Own => Ok(()),
            BrowserPages::Web | BrowserPages::Near => self.tell(&live, &sites),
            // Its pages are held to them already, and to nowhere else whoever says so.
            BrowserPages::SignedIn => self.reach_found(&live, &sites).await,
        };
        if let Err(error) = let_there {
            gone(&live.control).await;
            return Err(error);
        }
        let run = BrowserRun {
            id: live.id,
            session_id: context.session_id,
            agent_id: context.agent_id,
            task_id: context.task_id,
            pages,
            site: as_them_at,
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
            gone(&live.control).await;
            return Err(error);
        }
        self.watch_the_idle();
        Ok(live)
    }

    /// Start one for the web as an agent's is, for `context`, and end it: that it keeps its own
    /// sandbox inside this host's.
    ///
    /// # Errors
    ///
    /// Why it did not start, or what it says of its sandbox where that is not whole.
    pub(crate) async fn tried(&self, context: &CapabilityContext) -> Result<(), String> {
        let next = || self.0.supervisor.next_process_id();
        let worker = Worker::new(Known::anew(BrowserPages::Web, next), None);
        let root = std::env::temp_dir();
        let live = self
            .start(
                &worker,
                context,
                &root,
                &Loopback::Agent(None),
                BrowserPages::Web,
                self.place().await.map_err(|error| error.to_string())?,
            )
            .await
            .map_err(|error| error.to_string())?;
        let says = live.pages.says_of_its_sandbox().await;
        let whose = (context.session_id, context.agent_id);
        self.close(whose.0, whose.1, live, BrowserEndReason::Finished)
            .await;
        match says {
            Ok(says) if says.contains("You are adequately sandboxed") => Ok(()),
            Ok(says) => Err(format!(
                "it does not keep its own sandbox inside oath's: {}",
                oath_browser::seen::cut(says.lines().last().unwrap_or("it says nothing"), 200)
            )),
            Err(why) => Err(why.to_string()),
        }
    }

    /// A place among the browsers that run, made where all are taken by ending the one nobody has
    /// used for longest.
    pub(crate) async fn place(&self) -> CapabilityResult<Taken> {
        let places = &self.0.places;
        let waited = Instant::now();
        loop {
            let changed = places.changed().notified();
            if let Some(place) = places.take() {
                return Ok(place);
            }
            // One may have been let be for long enough only while this waits.
            if self.make_room().await {
                continue;
            }
            let left = FOR_A_PLACE.saturating_sub(waited.elapsed());
            if left.is_zero() {
                return Err(failed(format!(
                    "as many browsers are at work as this host runs at once, {}: try again when \
                     another agent is done with its, or its person raises `[browser] max`",
                    self.0.held.now().browser.max
                )));
            }
            let next = left.min(Duration::from_secs(2));
            let _ = tokio::time::timeout(next, changed).await;
        }
    }

    /// End those of the worker whose has gone unused for longest, and long enough; whether there
    /// was one. One at a list of steps is not idle, whenever it began.
    async fn make_room(&self) -> bool {
        let mut idle: Vec<_> = {
            let workers = lock(&self.0.workers);
            workers
                .iter()
                .map(|(whose, worker)| (*lock(&worker.used), *whose, Arc::clone(worker)))
                .filter(|(used, ..)| {
                    used.elapsed() >= MAY_MAKE_ROOM.min(self.0.held.now().browser.idle / 2)
                })
                .collect()
        };
        idle.sort_by_key(|(used, ..)| *used);
        for (_, whose, worker) in idle {
            let Ok(_nobody_is_at_it) = worker.list.try_lock() else {
                continue;
            };
            if lock(&worker.hands).is_some()
                || worker.open.try_lock().is_ok_and(|open| open.is_empty())
            {
                continue;
            }
            self.end_of(whose, &worker, BrowserEndReason::Evicted).await;
            return true;
        }
        false
    }

    /// End those nobody uses, for as long as this host is there.
    fn watch_the_idle(&self) {
        if self.0.watched.swap(true, Ordering::SeqCst) {
            return;
        }
        let host: Weak<Host> = Arc::downgrade(&self.0);
        let idle = self.0.held.now().browser.idle;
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
        let why = match reason {
            BrowserEndReason::Idle => Some(format!(
                "nobody used it for {} minutes",
                self.0.held.now().browser.idle.as_secs().div_ceil(60)
            )),
            BrowserEndReason::Evicted => {
                Some("another agent's was wanted, and it had gone unused for longest".to_owned())
            }
            _ => None,
        };
        if let (Some(why), false) = (why, open.is_empty()) {
            lock(&worker.news).push(format!(
                "your browser was ended: {why}. Its pages are gone, with what was typed in them, \
                 what sites kept there and what your pages were let ask; open what you need again \
                 with navigate"
            ));
        }
        let signed_in = open.signed_in.into_values().map(Some);
        let all = [open.own, open.web, open.near];
        for live in all.into_iter().chain(signed_in).flatten() {
            self.close(whose.session, whose.agent, live, reason).await;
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
        mut live: Live,
        reason: BrowserEndReason,
    ) {
        self.renew(&mut live).await;
        live.pages.close().await;
        // It ends itself; one that does not is ended.
        let ended = tokio::time::timeout(Duration::from_secs(5), live.control.ended()).await;
        if ended.is_err() {
            gone(&live.control).await;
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
                    let project = ProjectFiles {
                        filesystem: Arc::clone(&self.filesystem),
                        under: Mutex::default(),
                    };
                    Arc::new(Worker::new(
                        Known::anew(BrowserPages::Own, next),
                        Some(Arc::new(project)),
                    ))
                }),
        )
    }

    /// What `steps` are to be authorized for, done by `context`'s agent, as its person where they
    /// are signed in to the site `as_them_at`.
    ///
    /// # Errors
    ///
    /// Why one of them goes nowhere it could.
    pub(crate) fn needs(
        &self,
        context: &CapabilityContext,
        steps: &[(Step, Value)],
        as_them_at: Option<&str>,
    ) -> CapabilityResult<Needs> {
        let worker = self.worker(context);
        if let Some(site) = as_them_at {
            return self.needs_as_them(&worker, steps, site);
        }
        let known = lock(&worker.known);
        let mut sites: Vec<(Site, bool, ProcessId)> = Vec::new();
        let mut add = |site: Site| {
            if !sites.iter().any(|(known, ..)| *known == site) {
                let there = known.sites.contains(&site);
                let process = known.goes_to(&site);
                sites.push((site, there, process));
            }
        };
        // Where it is as it begins, until the list says where it goes.
        let mut at = known.at.clone().filter(|_| is_at_sites(known.here));
        for (index, (step, _)) in steps.iter().enumerate() {
            let to = leads(step).map_err(|why| invalid(format!("step {}: {why}", index + 1)))?;
            if let Some(to) = to {
                at = None;
                if to.leads == Leads::Web {
                    add(Site::of(&to.host, to.port).map_err(invalid)?);
                }
            } else if matches!(
                step,
                Step::SwitchTab { .. }
                    | Step::CloseTab { .. }
                    | Step::OpenFile { .. }
                    | Step::Follow { .. }
            ) {
                at = None;
            } else if step.tells()
                && let Some(at) = at.take()
            {
                add(at);
            }
        }
        Ok(Needs {
            process: known.web,
            as_them_at: None,
            was_given: false,
            sites,
            acts: steps.iter().any(|(step, _)| step.acts()),
            files: files_of(steps),
            folders: steps.iter().any(|(step, _)| {
                matches!(step, Step::OpenFile { .. } | Step::LoadExtension { .. })
            }),
        })
    }

    fn needs_as_them(
        &self,
        worker: &Worker,
        steps: &[(Step, Value)],
        site: &str,
    ) -> CapabilityResult<Needs> {
        let sites = self.browsers.0.sites.as_ref();
        let was_given = lock(&worker.known).handed_over.contains(site);
        if !was_given && sites.and_then(|sites| sites.get(site).ok()?).is_none() {
            return Err(invalid(format!(
                "its person is not signed in to {} for their agents: ask them to run `oath \
                 browser sign-in`, naming it",
                oath_browser::seen::cut(&oath_core::text::reveal(site), 100)
            )));
        }
        let handed = self.browsers.signed_in_with(worker, site);
        let mut machines = handed.machines;
        let name = site;
        let site = sites::as_signed_in(name, &machines).map_err(invalid)?;
        for (index, (step, _)) in steps.iter().enumerate() {
            let to = leads(step).map_err(|why| invalid(format!("step {}: {why}", index + 1)))?;
            let Some(to) = to else { continue };
            // A machine of theirs has them at each of its ports alike.
            if site.is_near() && site.holds(&to.host) {
                machines.push(format!("{}:{}", to.host, to.port));
            }
            if !site.holds(&to.host) {
                return Err(invalid(format!(
                    "step {}: signed in as its person the browser goes to {} alone; open {} in a \
                     list that does not say `signed_in`",
                    index + 1,
                    site.name,
                    to.host
                )));
            }
        }
        let site = sites::as_signed_in(name, &machines).map_err(invalid)?;
        let mut known = lock(&worker.known);
        let next = || self.browsers.0.supervisor.next_process_id();
        let process = *known
            .signed_in
            .entry(site.name.clone())
            .or_insert_with(next);
        Ok(Needs {
            process,
            as_them_at: Some(site),
            was_given,
            sites: Vec::new(),
            acts: steps.iter().any(|(step, _)| step.acts()),
            files: files_of(steps),
            folders: false,
        })
    }

    /// What going to `site` is to be authorized for.
    pub(crate) fn needs_to_go(&self, context: &CapabilityContext, site: &Site) -> Needs {
        let worker = self.worker(context);
        let known = lock(&worker.known);
        Needs {
            process: known.goes_to(site),
            as_them_at: None,
            was_given: false,
            sites: vec![(
                site.clone(),
                known.sites.contains(site),
                known.goes_to(site),
            )],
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
        let mut known = lock(&worker.known);
        // Where it is signed in the list it is in was authorized, and nothing else gets here.
        if known.here == BrowserPages::SignedIn && known.listing {
            return Ok(Needs {
                process: known.process(BrowserPages::SignedIn, || {
                    self.browsers.0.supervisor.next_process_id()
                }),
                as_them_at: None,
                was_given: false,
                sites: Vec::new(),
                acts: true,
                files: Vec::new(),
                folders: false,
            });
        }
        let at = known
            .at
            .clone()
            .filter(|_| is_at_sites(known.here))
            .ok_or_else(|| invalid("its browser is at no site"))?;
        let process = known.goes_to(&at);
        Ok(Needs {
            process,
            as_them_at: None,
            was_given: false,
            sites: if known.cleared.contains(&at) {
                Vec::new()
            } else {
                vec![(at, true, process)]
            },
            acts: true,
            files: Vec::new(),
            folders: false,
        })
    }

    /// The process whose page would send what the list being done asks to be sent.
    ///
    /// # Errors
    ///
    /// Where no list is being done on a page of the web.
    pub(crate) fn sends(&self, context: &CapabilityContext) -> CapabilityResult<ProcessId> {
        let worker = self.worker(context);
        let mut known = lock(&worker.known);
        let here = known.asks_of.unwrap_or(known.here);
        if here == BrowserPages::Own || !known.listing {
            return Err(invalid("its browser is at no page of the web"));
        }
        let next = || self.browsers.0.supervisor.next_process_id();
        Ok(known.process(here, next))
    }

    /// The process of its own pages, which would ask what the list being done asks to be asked.
    ///
    /// # Errors
    ///
    /// Where no list is being done on one.
    pub(crate) fn reaches(&self, context: &CapabilityContext) -> CapabilityResult<ProcessId> {
        let worker = self.worker(context);
        let known = lock(&worker.known);
        if known.here != BrowserPages::Own || !known.listing {
            return Err(invalid("its browser is at no page of its own"));
        }
        Ok(known.own)
    }

    /// Whom the pages of `context`'s agent's own were let ask, and the process that would.
    pub(crate) fn reached(&self, context: &CapabilityContext) -> Option<(ProcessId, Site)> {
        let worker = self.worker(context);
        let known = lock(&worker.known);
        Some((known.own, known.own_reaches.first()?.clone()))
    }

    /// Let the pages of `context`'s agent's own ask `sites` for things, from here on.
    pub(crate) async fn let_reach(
        &self,
        context: &CapabilityContext,
        sites: Vec<Site>,
    ) -> CapabilityResult<Success> {
        let worker = self.worker(context);
        let open = worker.open.lock().await;
        let own = open
            .own
            .as_ref()
            .ok_or_else(|| invalid("its browser is at no page of its own"))?;
        let names: Vec<String> = sites.iter().map(|site| site.name.clone()).collect();
        let all = {
            let mut known = lock(&worker.known);
            for site in sites {
                if !known.own_reaches.contains(&site) {
                    known.own_reaches.push(site);
                }
            }
            known.own_reaches.clone()
        };
        self.browsers.reach(own, &all)?;
        Ok(Success::text(format!(
            "its own pages may ask {}",
            names.join(", ")
        )))
    }

    /// Have `context`'s agent's browser open a machine of its person's that is known by the
    /// certificate they compared: its gateway takes no other, and the browser goes on past the fault.
    pub(crate) async fn let_trust(
        &self,
        context: &CapabilityContext,
        compared: &Compared,
    ) -> CapabilityResult<Success> {
        let worker = self.worker(context);
        let (here, at) = {
            let known = lock(&worker.known);
            (known.here, known.as_them_at.clone())
        };
        let open = worker.open.lock().await;
        let live = open
            .of(here, at.as_ref().map(|at| at.name.as_str()))
            .filter(|_| here != BrowserPages::Own)
            .ok_or_else(|| invalid("its browser is at no page of the web"))?;
        let (name, port) = &compared.at;
        live.gateway
            .pin(name, *port, &compared.certificate)
            .map_err(failed)?;
        live.pages.trust(&compared.host);
        Ok(Success::text(format!(
            "{} is known by the certificate its person compared",
            compared.host
        )))
    }

    /// Let `context`'s agent's browser go to `site`, the one for the web or the one for its person's
    /// own machines, and to those its tabs are at and no other.
    pub(crate) async fn let_go_to(
        &self,
        context: &CapabilityContext,
        site: Site,
    ) -> CapabilityResult<Success> {
        let worker = self.worker(context);
        let which = goes_to(&site);
        let open = worker.open.lock().await;
        let live = open.of(which, None);
        let hosts = live.map(|live| live.pages.tabs_at()).unwrap_or_default();
        let sites = {
            let mut known = lock(&worker.known);
            known.sites.retain(|known| {
                goes_to(known) != which
                    || *known != site && hosts.iter().any(|host| known.holds(host))
            });
            known.sites.push(site.clone());
            if known.listing && !known.cleared.contains(&site) {
                known.cleared.push(site.clone());
            }
            known.sites_of(which)
        };
        if let Some(live) = live {
            self.browsers.tell(live, &sites)?;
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
        let pages = Self::pages_here(&worker).await?;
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
        let came = tokio::select! {
            came = pages.step(step) => came,
            () = stopped(stop) => return unknown("it was stopped"),
        };
        self.came_to(context, &worker, &pages.at(), came)
    }

    /// Send what the page `context`'s agent is at as its person would, and was held to be asked
    /// about, marked as sent by `mark` before it is; and what its pages send there by themselves
    /// from here on, where what was answered `stands`.
    ///
    /// # Errors
    ///
    /// Why it was not sent, or that it is not known what came of it.
    pub(crate) async fn send(
        &self,
        context: &CapabilityContext,
        stands: bool,
        mark: &mut dyn oath_execution::DispatchMark,
        stop: Option<watch::Receiver<bool>>,
    ) -> CapabilityResult<Success> {
        let worker = self.worker(context);
        let pages = Self::pages_here(&worker).await?;
        mark.dispatched(Vec::new())?;
        let said = if stands { Said::Every } else { Said::These };
        let came = tokio::select! {
            came = pages.send_on(said) => came,
            () = stopped(stop) => return unknown("it was stopped"),
        };
        self.came_to(context, &worker, &pages.at(), came)
    }

    async fn pages_here(worker: &Worker) -> CapabilityResult<Arc<Pages>> {
        let (here, at) = {
            let known = lock(&worker.known);
            let here = known.asks_of.unwrap_or(known.here);
            (here, known.as_them_at.clone())
        };
        let open = worker.open.lock().await;
        open.of(here, at.as_ref().map(|at| at.name.as_str()))
            .filter(|_| here != BrowserPages::Own)
            .map(|live| Arc::clone(&live.pages))
            .ok_or_else(|| invalid("its browser is at no page of the web"))
    }

    /// What a step came to, for the list it is in and for its record.
    fn came_to(
        &self,
        context: &CapabilityContext,
        worker: &Worker,
        at: &str,
        came: Result<oath_browser::work::Done, Stopped>,
    ) -> CapabilityResult<Success> {
        let mut untrusted = Value::Null;
        let (told, leads, sends, of_the_page) = match came {
            Ok(done) => (done.told, None, Vec::new(), done.from_the_page),
            Err(Stopped::Untrusted { host, why }) => {
                untrusted = json!({ "host": host, "why": why });
                (String::new(), None, Vec::new(), false)
            }
            Err(Stopped::Reaches(hosts)) => {
                return Err(failed(format!(
                    "it asked {} for something",
                    hosts.join(", ")
                )));
            }
            Err(Stopped::Leads(to)) => (String::new(), Some(to.text), Vec::new(), false),
            Err(Stopped::Sends(changes)) => (
                String::new(),
                None,
                changes.iter().map(Sent::of).collect(),
                false,
            ),
            Err(Stopped::Said(why)) => return Err(failed(why)),
            Err(Stopped::Gone) => return unknown("the browser ended"),
        };
        let text = match (&leads, sends.as_slice()) {
            (Some(to), _) => format!("done; it leads to {to}"),
            (None, []) => told.clone(),
            (None, sends) => format!("done; its page would send {} changes", sends.len()),
        };
        let success = Success::text(text).with_value(&json!({
            "told": told, "leads": leads, "sends": sends, "of_the_page": of_the_page,
            "untrusted": untrusted
        }));
        let theirs = lock(&worker.known).here == BrowserPages::SignedIn;
        let site = lock(&worker.known).as_them_at.clone().filter(|_| theirs);
        Ok(match (site, context.operation) {
            (Some(site), Some(operation)) => {
                success.tainted(vec![crate::taint::Tainting::on_site(
                    &read_at(at, &site),
                    operation.operation_id,
                )])
            }
            _ => success,
        })
    }
}

/// The site whose data was read by whoever read a page at `at`, `site` being the one its person is
/// signed in to: another they signed in through knows nothing of that one.
fn read_at(at: &str, site: &Site) -> String {
    oath_browser::address::read(at)
        .ok()
        .filter(|at| !site.holds(&at.host))
        .and_then(|at| Site::of(&at.host, at.port).ok())
        .map_or_else(|| site.name.clone(), |other| other.name)
}

/// The files of the project `steps` open or give a page.
fn files_of(steps: &[(Step, Value)]) -> Vec<String> {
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
    files
}

fn unknown(why: &str) -> CapabilityResult<Success> {
    Err(CapabilityError::Interrupted {
        detail: format!("{why} as it was done; what the site made of it is not known"),
    })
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
