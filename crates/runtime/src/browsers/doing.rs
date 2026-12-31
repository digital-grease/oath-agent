//! A list of steps as it is done, one after another, and what is told of it.

use std::sync::Arc;
use std::time::Instant;

use oath_browser::address::{Address, Leads};
use oath_browser::step::Step;
use oath_browser::work::{Browser as Pages, Done, FileMade, Stopped};
use oath_core::browser::BrowserEndReason;
use oath_core::event::{BrowserLoaded, BrowserNavigated, DomainEvent};
use oath_core::ids::BrowserId;
use oath_core::sandbox::BrowserPages;
use oath_execution::browser::files::Files;
use oath_execution::capability::browser::Site;
use oath_execution::capability::{Authorization, CapabilityContext};
use oath_execution::egress::Loads;
use oath_execution::python::protocol::HostCallError;
use oath_execution::{CapabilityError, CapabilityResult};
use oath_store::StateMutation;
use oath_store::artifact::PutRequest;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::asked::leads;
use super::{AgentsBrowser, Listing, Loopback, Open, TOOL, Worker, failed, lock, stopped};
use crate::skills::SkillCalls;
use crate::tools::{MAX_FILE_OBSERVATION_BYTES, Success};

/// The largest file a page may give that is kept, in bytes. **Provisional**.
const LARGEST_GIVEN: u64 = 512 << 20;

/// The most pictures one list is given back. **Provisional**: as many as a model looks at with
/// care at once.
const MOST_PICTURES: usize = 6;

/// How much is told unasked of a page that has just come up, in bytes.
const GLANCE: usize = 3_000;

/// The most code is given of what a list came to, in bytes; the rest is in its artifact.
const LONGEST_FOR_CODE: usize = 256 * 1024;

/// The most hosts one record names.
const MOST_HOSTS: usize = 100;

/// A list of steps, read and authorized.
#[derive(Debug)]
pub(crate) struct Ready {
    /// Each, with what it was written as.
    pub(crate) steps: Vec<(Step, Value)>,
    /// The sites its browser was let go to for it.
    pub(crate) sites: Vec<Site>,
    /// The authority to read the project's files it names, where it names any.
    pub(crate) files: Option<Authorization>,
    /// Whether the model it is told to is shown pictures.
    pub(crate) takes_images: bool,
}

/// Why a list goes no further.
enum Cut {
    /// This step cannot be done.
    Said(String),
    /// Its browser is gone.
    Gone(String),
    /// Whoever asked stopped it.
    Stopped,
}

impl From<CapabilityError> for Cut {
    fn from(error: CapabilityError) -> Self {
        Self::Said(match error {
            CapabilityError::ProcessFailed { detail }
            | CapabilityError::InvalidArguments { detail } => detail,
            other => other.to_string(),
        })
    }
}

/// One step told, or what is told after them.
struct Part {
    /// What it was to do and whether it was done, where it is a step.
    step: Option<(&'static str, bool)>,
    head: String,
    /// What it read, which is shortened where all of it does not fit.
    words: String,
    /// Whether it holds what a page of the web says.
    outside: bool,
}

impl Part {
    /// What it says, without what a step begins its line with, as many lines as fit in `most`
    /// bytes.
    fn said(&self, most: usize) -> String {
        let head = match self.step {
            Some(_) => self
                .head
                .split_once(':')
                .map_or("", |(_, said)| said.trim_start()),
            None => &self.head,
        };
        format!("{head}{}", lines_within(&self.words, most))
            .trim_end()
            .to_owned()
    }

    /// The host's own words.
    const fn host(head: String) -> Self {
        Self {
            step: None,
            head,
            words: String::new(),
            outside: false,
        }
    }
}

/// A list of steps being done.
struct List<'a> {
    of: &'a AgentsBrowser,
    worker: &'a Worker,
    context: &'a CapabilityContext,
    /// The authority to read the files of the project its steps name.
    reads: Option<Arc<Authorization>>,
    calls: &'a mut dyn SkillCalls,
    stop: watch::Receiver<bool>,
    told: Vec<Part>,
    pictures: Vec<oath_browser::work::Picture>,
    /// The files kept, each an artifact.
    kept: Vec<oath_core::ids::ArtifactId>,
    news: Vec<String>,
    /// What was found of the checks of each page the agent serves, and whether all of them held.
    checks: Vec<(BrowserId, String, bool)>,
    /// Whether anything was done on a page.
    acted: bool,
}

impl AgentsBrowser {
    /// Do the steps that are `ready` one after another for `context`'s agent, asking what has to be
    /// asked as they are done by `calls`.
    ///
    /// # Errors
    ///
    /// Why it was cut off, with what it had come to. A step that cannot be done is told in what
    /// is given back.
    pub(crate) async fn run(
        &self,
        context: &CapabilityContext,
        ready: Ready,
        calls: &mut dyn SkillCalls,
        stop: watch::Receiver<bool>,
    ) -> Result<Success, (CapabilityError, String)> {
        let Ready {
            steps,
            sites,
            files,
            takes_images,
        } = ready;
        let worker = self.worker(context);
        let _one_at_a_time = worker.list.lock().await;
        let _listing = Listing::of(&worker, sites);
        let mut doing = List {
            of: self,
            worker: &worker,
            context,
            reads: files.map(Arc::new),
            calls,
            stop,
            told: Vec::new(),
            pictures: Vec::new(),
            kept: Vec::new(),
            news: Vec::new(),
            checks: Vec::new(),
            acted: false,
        };
        let went = doing.went().await;
        let count = steps.len();
        let written: Vec<Value> = steps.iter().map(|(_, written)| written.clone()).collect();
        let mut last_reads = false;
        let mut done = 0;
        let mut cut = None;
        for (before, (step, _)) in steps.iter().enumerate() {
            let at = before + 1;
            *lock(&worker.used) = Instant::now();
            let name = step.name();
            last_reads = matches!(name, "read_page" | "find" | "get_page_text");
            let came = doing.one(step, &written[before..]).await;
            let why = match came {
                Ok(came) => {
                    let held = came.held;
                    doing.tell(at, name, came);
                    if held != Some(false) {
                        done = at;
                        continue;
                    }
                    break;
                }
                Err(_) if *doing.stop.borrow() => {
                    cut = Some(CapabilityError::ProcessFailed {
                        detail: format!("stopped at step {at} of {count}, {name}"),
                    });
                    "stopped".to_owned()
                }
                Err(Cut::Said(why)) => format!("not done: {why}"),
                Err(Cut::Stopped) => "stopped".to_owned(),
                Err(Cut::Gone(why)) => why,
            };
            doing.told.push(Part {
                step: Some((name, false)),
                ..Part::host(format!("{at} {name}: {why}\n"))
            });
            break;
        }
        *lock(&worker.used) = Instant::now();
        // The step that was not, and those after it.
        let left = count.saturating_sub(done + 1);
        if left > 0 {
            doing.told.push(Part::host(format!(
                "({left} step{} after it not done)\n",
                if left == 1 { "" } else { "s" }
            )));
        }
        let acted = doing.acted;
        doing.after(went, last_reads).await;
        let came = doing
            .finish(takes_images, done, count)
            .map_err(|error| (error, String::new()))?;
        match cut {
            None => Ok(came),
            // What was under way as it was stopped may have been done or not.
            Some(CapabilityError::ProcessFailed { detail }) if acted => {
                Err((CapabilityError::Interrupted { detail }, came.observation))
            }
            Some(error) => Err((error, came.observation)),
        }
    }
}

impl List<'_> {
    fn here(&self) -> BrowserPages {
        lock(&self.worker.known).here
    }

    /// The browser for `which` pages, if it runs.
    async fn running(&mut self, which: BrowserPages) -> Option<Arc<Pages>> {
        let open = self.worker.open.lock().await;
        let live = match which {
            BrowserPages::Own => &open.own,
            _ => &open.web,
        };
        live.as_ref().map(|live| Arc::clone(&live.pages))
    }

    /// The browser for `which` pages, started where it does not run.
    async fn browser(&mut self, which: BrowserPages) -> Result<Arc<Pages>, Cut> {
        let mut open = self.worker.open.lock().await;
        let place = |open: &mut Open| match which {
            BrowserPages::Own => std::mem::take(&mut open.own),
            _ => std::mem::take(&mut open.web),
        };
        if let Some(live) = place(&mut open) {
            if live.pages.is_gone() {
                self.of
                    .browsers
                    .close(
                        self.context.session_id,
                        self.context.agent_id,
                        &live,
                        BrowserEndReason::Crashed,
                    )
                    .await;
                self.news.push(
                    "the browser had ended, and its pages with it; it is started anew".into(),
                );
                let next = self.of.browsers.0.supervisor.next_process_id();
                let mut known = lock(&self.worker.known);
                match which {
                    BrowserPages::Own => known.own = next,
                    _ => known.web = next,
                }
            } else {
                let pages = Arc::clone(&live.pages);
                match which {
                    BrowserPages::Own => open.own = Some(live),
                    _ => open.web = Some(live),
                }
                return Ok(pages);
            }
        }
        let live = self
            .of
            .browsers
            .start(
                self.worker,
                self.context,
                &self.of.root,
                &self.of.loopback,
                which,
            )
            .await?;
        let pages = Arc::clone(&live.pages);
        match which {
            BrowserPages::Own => open.own = Some(live),
            _ => open.web = Some(live),
        }
        Ok(pages)
    }

    async fn went(&mut self) -> (Option<String>, u64) {
        match self.running(self.here()).await {
            Some(pages) => pages.went(),
            None => (None, 0),
        }
    }

    async fn ask(&mut self, method: &str, arguments: Value) -> Result<Value, Cut> {
        self.calls
            .call(TOOL, method, arguments, self.stop.clone())
            .await
            .map_err(|HostCallError { message, .. }| Cut::Said(message))
    }

    /// Let its browser go to `to`, as the list was authorized to or whoever is asked says, with
    /// what is to be done from there on.
    async fn go(&mut self, to: &Address, then: &[Value]) -> Result<(), Cut> {
        let site = Site::of(&to.host, to.port).map_err(Cut::Said)?;
        if lock(&self.worker.known).cleared.contains(&site) {
            self.of.let_go_to(self.context, site).await?;
            return Ok(());
        }
        self.ask("go", json!({ "url": to.text, "then": then }))
            .await
            .map(|_| ())
    }

    /// Hold the browser for the web to the hosts its pages had, before a script of the agent's runs
    /// in one: it could otherwise send what it finds anywhere.
    async fn freeze(&mut self) {
        let mut open = self.worker.open.lock().await;
        if let Some(web) = &mut open.web
            && self.of.browsers.0.settings.loads
        {
            web.gateway.loads(Loads::WhatItHad);
            web.frozen = true;
        }
    }

    /// Let its pages load what they need again, once none is there that such a script ran in.
    async fn thaw(&mut self) {
        let mut open = self.worker.open.lock().await;
        if let Some(web) = &mut open.web
            && web.frozen
            && !web.pages.scripted()
        {
            web.gateway.loads(Loads::Anything);
            web.frozen = false;
        }
    }

    fn reads(&self) -> Result<Arc<Authorization>, Cut> {
        self.reads
            .clone()
            .ok_or_else(|| Cut::Said("this list was let read no file of the project".to_owned()))
    }

    /// A file of the project, whole.
    async fn read(&mut self, path: &str) -> Result<Vec<u8>, Cut> {
        let reads = self.reads()?;
        let read = self
            .of
            .filesystem
            .read_bytes_authorized(&reads, path)
            .await?;
        Ok(read.bytes)
    }

    /// The folder files are passed to the browser for `which` pages by.
    async fn files(&mut self, which: BrowserPages) -> Result<Arc<Files>, Cut> {
        let open = self.worker.open.lock().await;
        let live = match which {
            BrowserPages::Own => &open.own,
            _ => &open.web,
        };
        live.as_ref()
            .map(|live| Arc::clone(&live.files))
            .ok_or_else(|| Cut::Said("no page is open; open one with navigate".to_owned()))
    }

    /// `step` as the browser for `which` pages does it, the project's files it names put where that
    /// browser finds them; none where it is done as it is asked for.
    async fn with_files(&mut self, step: &Step, which: BrowserPages) -> Result<Option<Step>, Cut> {
        let unwritten = |error: std::io::Error| {
            Cut::Said(format!("the browser could not be given it: {error}"))
        };
        Ok(Some(match step {
            Step::FileUpload { reference, paths } => {
                let files = self.files(which).await?;
                let mut given = Vec::new();
                for path in paths {
                    let bytes = self.read(path).await?;
                    let name = path.rsplit('/').next().unwrap_or(path);
                    given.push(files.give(name, &bytes).map_err(unwritten)?);
                }
                Step::FileUpload {
                    reference: reference.clone(),
                    paths: given,
                }
            }
            Step::LoadExtension { path } => {
                let files = self.files(which).await?;
                let reads = self.reads()?;
                let folder = self
                    .of
                    .filesystem
                    .read_folder_authorized(&reads, path)
                    .await?;
                if !folder.iter().any(|file| file.path == "manifest.json") {
                    return Err(Cut::Said(format!(
                        "{path} has no manifest.json, so it is no extension"
                    )));
                }
                let folder = folder
                    .iter()
                    .map(|file| (file.path.as_str(), file.bytes.as_slice()));
                Step::LoadExtension {
                    path: files.give_folder(folder).map_err(unwritten)?,
                }
            }
            Step::Emulate { device } => {
                for (given, name) in [
                    (&device.camera, oath_execution::browser::CAMERA),
                    (&device.microphone, oath_execution::browser::MICROPHONE),
                ] {
                    let Some(path) = given else { continue };
                    if which != BrowserPages::Own {
                        return Err(Cut::Said(
                            "a camera and a microphone are given to your own pages alone"
                                .to_owned(),
                        ));
                    }
                    let bytes = self.read(path).await?;
                    self.files(which)
                        .await?
                        .place(name, &bytes)
                        .map_err(unwritten)?;
                }
                return Ok(None);
            }
            _ => return Ok(None),
        }))
    }

    /// Keep a file a step made: as an artifact, and where its commands find it.
    async fn keep(&mut self, made: FileMade, which: BrowserPages) -> Result<String, Cut> {
        let (name, media_type, bytes) = match made {
            FileMade::Bytes {
                name,
                media_type,
                bytes,
            } => (name, media_type, bytes),
            FileMade::Given { id, name } => {
                let bytes = self
                    .files(which)
                    .await?
                    .given(&id, LARGEST_GIVEN)
                    .map_err(|error| Cut::Said(format!("it was not kept: {error}")))?;
                (name, "application/octet-stream".to_owned(), bytes)
            }
        };
        let kept = self
            .of
            .browsers
            .0
            .artifacts
            .put(
                &bytes,
                PutRequest::new(oath_core::artifact::ArtifactKind::Blob, &media_type),
            )
            .map_err(|error| Cut::Said(format!("it was not kept: {error}")))?;
        self.kept.push(kept.id);
        let mut told = format!("kept {name}, {} bytes, as {}", bytes.len(), kept.id);
        if self.of.runs_commands {
            let shared = match &self.of.loopback {
                Loopback::Program(shared) => Some(shared.clone()),
                Loopback::Agent(Some(own)) => own.get().await.ok(),
                Loopback::Agent(None) => None,
            };
            match shared.map(|shared| shared.leave(&name, &bytes)) {
                Some(Ok(at)) => told.push_str(&format!(", and at {at} for your commands")),
                Some(Err(error)) => tracing::warn!(%error, "a page's file was not left in /tmp"),
                None => {}
            }
        }
        Ok(told)
    }

    /// Do the first of `written`, which is `step`.
    async fn one(&mut self, step: &Step, written: &[Value]) -> Result<Done, Cut> {
        let after = &written[1..];
        if let Step::OpenFile { .. } = step {
            *lock(&self.worker.project.under) = Some(self.reads()?);
            let pages = self.browser(BrowserPages::Own).await?;
            lock(&self.worker.known).here = BrowserPages::Own;
            return self.by_hand(&pages, BrowserPages::Own, step, after).await;
        }
        if let Step::LoadExtension { .. } = step {
            let pages = self.browser(BrowserPages::Own).await?;
            self.calls.dispatched(Vec::new())?;
            self.acted = true;
            let step = self.with_files(step, BrowserPages::Own).await?;
            let Some(step) = step else {
                unreachable!("it names a folder")
            };
            return self.by_hand(&pages, BrowserPages::Own, &step, after).await;
        }
        // A step that names where to go is done in the browser for there.
        if let Some(to) = leads(step).map_err(Cut::Said)? {
            let which = match to.leads {
                Leads::Own => BrowserPages::Own,
                Leads::Web => {
                    self.go(&to, written).await?;
                    BrowserPages::Web
                }
            };
            let pages = self.browser(which).await?;
            lock(&self.worker.known).here = which;
            // What a script of the agent's left in this tab is gone before the tab goes on.
            if which == BrowserPages::Web && matches!(step, Step::Navigate { .. }) {
                pages
                    .leave_the_script()
                    .await
                    .map_err(|stopped| match stopped {
                        Stopped::Said(why) => Cut::Said(why),
                        other => Cut::Gone(format!("{other:?}")),
                    })?;
                self.thaw().await;
            }
            return self.by_hand(&pages, which, step, after).await;
        }
        // A tab is gone to by its name, whichever browser it is in.
        let which = match step {
            Step::SwitchTab { tab } | Step::CloseTab { tab: Some(tab) } => {
                if tab.starts_with("web-") {
                    BrowserPages::Web
                } else {
                    BrowserPages::Own
                }
            }
            _ => self.here(),
        };
        if matches!(step, Step::ListTabs {}) {
            return Ok(self.tabs().await);
        }
        let pages = match self.running(which).await {
            Some(pages) if !pages.is_gone() => pages,
            Some(_) => {
                return Err(Cut::Gone(
                    "the browser has ended, and its pages with it; open them again with navigate"
                        .to_owned(),
                ));
            }
            None if matches!(step, Step::NewTab { .. }) => self.browser(which).await?,
            None => {
                return Err(Cut::Said(
                    "no page is open; open one with navigate".to_owned(),
                ));
            }
        };
        if matches!(step, Step::SwitchTab { .. }) {
            lock(&self.worker.known).here = which;
        }
        if !step.acts() {
            self.with_files(step, which).await?;
            return self.by_hand(&pages, which, step, after).await;
        }
        self.calls.dispatched(Vec::new())?;
        self.acted = true;
        if which == BrowserPages::Own {
            let with_files = self.with_files(step, which).await?;
            let step = with_files.as_ref().unwrap_or(step);
            return self.by_hand(&pages, which, step, after).await;
        }
        // On the web, a call of its own, recorded before it is done, at a site this list was
        // authorized for.
        let at = pages.at();
        let here = oath_browser::address::read(&at).map_err(Cut::Said)?;
        let site = Site::of(&here.host, here.port).map_err(Cut::Said)?;
        if !lock(&self.worker.known).is_cleared(&here.host) {
            self.go(&here, written).await?;
        }
        {
            let mut known = lock(&self.worker.known);
            // The one of these the page is at, by which its call is judged.
            known.at = known
                .cleared
                .iter()
                .find(|cleared| cleared.holds(&here.host))
                .cloned()
                .or(Some(site));
        }
        if let Some(Step::FileUpload { paths, .. }) = self.with_files(step, which).await? {
            lock(&self.worker.known).given = Some(paths);
        }
        if matches!(step, Step::JavascriptExec { .. }) {
            self.freeze().await;
        }
        let came = self
            .ask("do", json!({ "step": written[0], "at": at }))
            .await?;
        let leads = came["leads"].as_str().map(oath_browser::address::read);
        let came = match leads {
            Some(Ok(to)) => Err(Stopped::Leads(to)),
            Some(Err(why)) => Err(Stopped::Said(why)),
            None => Ok(Done {
                told: came["told"].as_str().unwrap_or_default().to_owned(),
                from_the_page: came["of_the_page"].as_bool().unwrap_or(false),
                ..Done::default()
            }),
        };
        self.done(&pages, which, came, after).await
    }

    /// Do `step` in `pages`, those of `which`, for as long as nobody stops it.
    async fn by_hand(
        &mut self,
        pages: &Pages,
        which: BrowserPages,
        step: &Step,
        after: &[Value],
    ) -> Result<Done, Cut> {
        let came = tokio::select! {
            came = pages.step(step) => came,
            () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
        };
        self.done(pages, which, came, after).await
    }

    /// See a step through: where it leads elsewhere, its page is held until it is known whether it
    /// may go.
    async fn done(
        &mut self,
        pages: &Pages,
        which: BrowserPages,
        mut came: Result<Done, Stopped>,
        after: &[Value],
    ) -> Result<Done, Cut> {
        loop {
            match came {
                Ok(mut done) => {
                    // What the agent's own server says is as its commands find it.
                    done.from_the_page &= which != BrowserPages::Own;
                    if let (Some(held), BrowserPages::Own) = (done.held, which) {
                        self.checked(pages, held).await;
                    }
                    if let Some(made) = done.file.take() {
                        done.told = self.keep(made, which).await?;
                    }
                    return Ok(done);
                }
                Err(Stopped::Said(why)) => return Err(Cut::Said(why)),
                Err(Stopped::Gone) => {
                    return Err(Cut::Gone(
                        "the browser ended as it was done, and its pages with it".to_owned(),
                    ));
                }
                Err(Stopped::Leads(to)) => {
                    let may = self.may_go(which, &to, after).await;
                    came = tokio::select! {
                        came = pages.go_on(may) => came,
                        () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
                    };
                }
            }
        }
    }

    async fn may_go(
        &mut self,
        which: BrowserPages,
        to: &Address,
        after: &[Value],
    ) -> Result<(), String> {
        if to.leads == Leads::Own && which == BrowserPages::Own {
            return Ok(());
        }
        if to.leads == Leads::Own {
            return Err("a page of the web is not let go to this computer".to_owned());
        }
        if which == BrowserPages::Own {
            return Err(format!(
                "a page of your own does not go to the web; open {} with navigate if it is wanted",
                to.text
            ));
        }
        match self.go(to, after).await {
            Ok(()) => Ok(()),
            Err(Cut::Said(why) | Cut::Gone(why)) => Err(why),
            Err(Cut::Stopped) => Err("it was stopped".to_owned()),
        }
    }

    /// Note what a check of a page of the agent's own came to.
    async fn checked(&mut self, pages: &Pages, held: bool) {
        let browser = self.worker.open.lock().await.own.as_ref().map(|own| own.id);
        let Some(browser) = browser else { return };
        let page = oath_core::browser::page_of(&pages.at());
        if page.is_empty() {
            return;
        }
        match self
            .checks
            .iter_mut()
            .find(|(of, known, _)| *of == browser && *known == page)
        {
            Some((_, _, all)) => *all &= held,
            None => self.checks.push((browser, page, held)),
        }
    }

    async fn tabs(&mut self) -> Done {
        let mut told = Vec::new();
        let mut outside = false;
        for which in [BrowserPages::Own, BrowserPages::Web] {
            if let Some(pages) = self.running(which).await
                && !pages.is_gone()
            {
                let tabs = pages.tabs();
                outside |= which != BrowserPages::Own;
                told.push(if which == self.here() {
                    tabs
                } else {
                    // Marked in the browser steps are done in alone.
                    tabs.replacen("* ", "  ", 1)
                });
            }
        }
        Done {
            told: if told.is_empty() {
                "no tab is open".to_owned()
            } else {
                told.join("\n")
            },
            from_the_page: outside,
            ..Done::default()
        }
    }

    fn tell(&mut self, at: usize, name: &'static str, done: Done) {
        let long = done.told.contains('\n');
        let mut head = format!("{at} {name}:{}", if long { "\n" } else { " " });
        let mut words = done.told;
        if let Some(picture) = done.picture {
            if self.pictures.len() < MOST_PICTURES {
                self.pictures.push(picture);
                words = format!("picture {}", self.pictures.len());
            } else {
                words = format!("not kept: a list is given back {MOST_PICTURES} pictures");
            }
        }
        if !long {
            head.push_str(&words);
            head.push('\n');
            words = String::new();
        } else if !words.ends_with('\n') {
            words.push('\n');
        }
        self.told.push(Part {
            step: Some((name, done.held != Some(false))),
            head,
            words,
            outside: done.from_the_page,
        });
    }

    /// What is told of the pages without being asked for: what went wrong on them meanwhile, and
    /// what can be done on one that has just come up.
    async fn after(&mut self, went: (Option<String>, u64), last_reads: bool) {
        let which = self.here();
        self.record().await;
        self.leave_what_was_left().await;
        self.thaw().await;
        let Some(pages) = self.running(which).await else {
            return;
        };
        self.news.extend(pages.news());
        for news in std::mem::take(&mut self.news) {
            self.told.push(Part {
                step: None,
                head: format!("! {news}\n"),
                words: String::new(),
                outside: which != BrowserPages::Own,
            });
        }
        if last_reads || pages.went() == went || pages.is_gone() {
            return;
        }
        let glance = tokio::select! {
            glance = pages.glance(GLANCE) => glance,
            () = stopped(Some(self.stop.clone())) => return,
        };
        if let Ok(glance) = glance {
            self.told.push(Part {
                step: None,
                head: "In view now, to be acted on:\n".to_owned(),
                words: glance,
                outside: which != BrowserPages::Own,
            });
        }
    }

    /// A site no tab is at any more is asked about again; and where the next step will be done is
    /// noted, for what it is authorized for.
    async fn leave_what_was_left(&mut self) {
        let open = self.worker.open.lock().await;
        let Some(web) = &open.web else { return };
        let hosts = web.pages.tabs_at();
        let at = oath_browser::address::read(&web.pages.at())
            .ok()
            .filter(|at| at.leads == Leads::Web)
            .and_then(|at| Site::of(&at.host, at.port).ok());
        let sites = {
            let mut known = lock(&self.worker.known);
            known
                .sites
                .retain(|site| hosts.iter().any(|host| site.holds(host)));
            known.at = at.map(|at| {
                let known = known.sites.iter().find(|site| site.name == at.name);
                known.cloned().unwrap_or(at)
            });
            known.sites.clone()
        };
        if let Err(error) = self.of.browsers.tell(web, &sites) {
            tracing::warn!(%error, "a browser was not held to the sites it is at");
        }
    }

    /// Record where its tabs have gone and whom their pages asked since this was last done.
    async fn record(&mut self) {
        let mut open = self.worker.open.lock().await;
        let Open { own, web } = &mut *open;
        for live in [own, web].into_iter().flatten() {
            for (tab, address) in live.pages.addresses() {
                let address = address
                    .split(['?', '#'])
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                if address.starts_with("about:") || live.at.get(&tab) == Some(&address) {
                    continue;
                }
                live.at.insert(tab.clone(), address.clone());
                self.note(DomainEvent::BrowserNavigated(BrowserNavigated {
                    browser_id: live.id,
                    tab,
                    address: oath_browser::seen::cut(&oath_browser::seen::tidy(&address), 500),
                }));
            }
            let mut new: Vec<String> = live
                .pages
                .hosts()
                .into_iter()
                .filter(|host| !live.hosts.contains(host))
                .collect();
            if !new.is_empty() {
                live.hosts.extend(new.iter().cloned());
                let more = new.len().saturating_sub(MOST_HOSTS);
                new.truncate(MOST_HOSTS);
                self.note(DomainEvent::BrowserLoaded(BrowserLoaded {
                    browser_id: live.id,
                    hosts: new,
                    more: u32::try_from(more).unwrap_or(u32::MAX),
                }));
            }
        }
    }

    fn note(&self, event: DomainEvent) {
        if let Err(error) = self.of.browsers.record(self.context, event, Vec::new()) {
            tracing::warn!(%error, "where a browser went was not recorded");
        }
    }

    /// What the list came to, its readings cut to fit where they do not, all of it kept then.
    fn finish(self, takes_images: bool, done: usize, of: usize) -> CapabilityResult<Success> {
        let mut artifacts = self.kept.clone();
        let mut viewed = Vec::new();
        let mut pictures = String::new();
        let mut shown = Vec::new();
        for (at, picture) in self.pictures.iter().enumerate() {
            let Some((facts, bytes)) = crate::files::checked("image/png", picture.bytes.clone())
            else {
                continue;
            };
            let kept = self
                .of
                .browsers
                .0
                .artifacts
                .put(
                    &bytes,
                    PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "image/png"),
                )
                .map_err(|error| failed(format!("a picture could not be kept: {error}")))?;
            artifacts.push(kept.id);
            shown.push(json!({ "artifact_id": kept.id, "of": picture.of }));
            pictures.push_str(&format!(
                "picture {}: {}, {}x{} pixels, {}{}\n",
                at + 1,
                picture.of,
                facts.width,
                facts.height,
                kept.id,
                if takes_images {
                    ""
                } else {
                    ", not shown: this model takes no pictures"
                }
            ));
            if takes_images {
                viewed.push(Arc::new(
                    oath_execution::capability::artifact::Viewed::image(kept.id, facts, bytes),
                ));
            }
        }
        let outside = self.told.iter().any(|part| part.outside);
        let whole: String = self
            .told
            .iter()
            .flat_map(|part| [part.head.as_str(), part.words.as_str()])
            .chain([pictures.as_str()])
            .collect();
        let room = MAX_FILE_OBSERVATION_BYTES;
        let mut kept_whole = None;
        let text = if whole.len() <= room {
            whole.clone()
        } else {
            let kept = self
                .of
                .browsers
                .0
                .artifacts
                .put(
                    whole.as_bytes(),
                    PutRequest::new(
                        oath_core::artifact::ArtifactKind::ResultSet,
                        "text/plain; charset=utf-8",
                    ),
                )
                .ok()
                .map(|artifact| artifact.id);
            artifacts.extend(kept);
            kept_whole = kept;
            let note = kept.map_or_else(
                || "(cut to fit)\n".to_owned(),
                |id| format!("(cut to fit: all of it is {id}, which artifact.read reads; a `ref` or a filter reads less)\n"),
            );
            let fixed: usize = self.told.iter().map(|part| part.head.len()).sum::<usize>()
                + pictures.len()
                + note.len();
            let words: usize = self.told.iter().map(|part| part.words.len()).sum();
            let left = room.saturating_sub(fixed);
            let mut text = String::with_capacity(room);
            for part in &self.told {
                text.push_str(&part.head);
                let share = if words == 0 {
                    0
                } else {
                    usize::try_from(part.words.len() as u128 * left as u128 / words as u128)
                        .unwrap_or(0)
                };
                text.push_str(lines_within(&part.words, share));
            }
            text.push_str(&note);
            text.push_str(&pictures);
            text
        };
        let for_each = LONGEST_FOR_CODE / self.told.len().max(1);
        let (steps, after): (Vec<&Part>, Vec<&Part>) =
            self.told.iter().partition(|part| part.step.is_some());
        let value = json!({
            "ok": done == of,
            "steps": steps
                .iter()
                .filter_map(|part| Some((part.step?, part)))
                .map(|((name, done), part)| {
                    json!({ "do": name, "done": done, "told": part.said(for_each) })
                })
                .collect::<Vec<_>>(),
            "after": after
                .iter()
                .map(|part| part.said(for_each))
                .collect::<Vec<_>>()
                .join("\n"),
            "told": text.as_str(),
            "whole": kept_whole,
            "pictures": shown,
            "files": self.kept,
            "outside": outside,
        });
        let mut success = Success::text(text).bounded_at(room).with_value(&value);
        if outside {
            success = success.worth(oath_core::authority::EvidenceAuthority::ExternalSource);
        }
        success.artifacts = artifacts;
        success.viewed = viewed;
        if let Some(operation) = self.context.operation {
            let now = self.of.browsers.0.clock.now();
            success.state = self
                .checks
                .iter()
                .map(|(browser, page, held)| {
                    StateMutation::InsertPageChecks(Box::new(oath_core::browser::PageChecks {
                        operation_id: operation.operation_id,
                        browser_id: *browser,
                        page: page.clone(),
                        held: *held,
                        checked_at: now,
                    }))
                })
                .collect();
        }
        Ok(success)
    }
}

/// As many whole lines of `text` as fit in `bytes`.
fn lines_within(text: &str, bytes: usize) -> &str {
    if text.len() <= bytes {
        return text;
    }
    let mut end = bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].rfind('\n').map_or("", |at| &text[..=at])
}
