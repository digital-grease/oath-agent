//! A list of steps as it is done, one after another, and what is told of it.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use oath_browser::address::{Address, Leads};
use oath_browser::reading::Named;
use oath_browser::step::Step;
use oath_browser::work::{Browser as Pages, Done, FileMade, Said, Stopped};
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

use super::asked::{Sent, leads};
use super::{
    AgentsBrowser, Listing, Loopback, Open, TOOL, Worker, failed, goes_to, is_at_sites, lock,
    stopped,
};
use crate::skills::SkillCalls;
use crate::tools::{MAX_FILE_OBSERVATION_BYTES, Success};

/// The largest file a page may give that is kept, in bytes. **Provisional**.
const LARGEST_GIVEN: u64 = 512 << 20;

/// The most pictures one list is given back. **Provisional**: as many as a model looks at with
/// care at once.
pub(super) const MOST_PICTURES: usize = 6;

/// How much is told unasked of a page that has just come up, in bytes.
const GLANCE: usize = 3_000;

/// The longest that is told on the line of its step.
const LONGEST_LINE: usize = 400;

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
    /// The site it is done at as its person, where it is.
    pub(crate) as_them_at: Option<Site>,
    /// The authority to read the project's files it names, where it names any.
    pub(crate) files: Option<Authorization>,
    /// Whether the model it is told to is shown pictures.
    pub(crate) takes_images: bool,
    /// The most pixels a side of one that it sees, where it says.
    pub(crate) image_side: Option<u32>,
    /// Whether its own pages ask whom they were let ask anew, for what the task has read since.
    pub(crate) asks_again: bool,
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
    /// The things of the page it tells of.
    found: Vec<Named>,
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
        format!("{head}{}", within(&self.words, most))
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
            found: Vec::new(),
        }
    }

    /// What it tells of, for code, at most `most` bytes of names.
    fn found(&self, most: usize) -> Vec<Value> {
        let mut left = most;
        self.found
            .iter()
            .map_while(|thing| {
                let long = thing.name.len()
                    + thing.value.as_ref().map_or(0, String::len)
                    + thing.address.as_ref().map_or(0, String::len)
                    + 100;
                left = left.checked_sub(long)?;
                Some(
                    json!({ "ref": thing.reference, "role": thing.role, "name": thing.name,
                             "value": thing.value, "states": thing.states,
                             "address": thing.address }),
                )
            })
            .collect()
    }
}

/// A list of steps being done.
struct List<'a> {
    of: &'a AgentsBrowser,
    worker: &'a Worker,
    context: &'a CapabilityContext,
    /// The site it is done at as its person, where it is.
    as_them_at: Option<Site>,
    /// The most pixels a side of a picture that whoever is shown it sees, where it says.
    image_side: Option<u32>,
    /// The authority to read the files of the project its steps name.
    reads: Option<Arc<Authorization>>,
    calls: &'a mut dyn SkillCalls,
    stop: watch::Receiver<bool>,
    told: Vec<Part>,
    pictures: Vec<oath_browser::work::Picture>,
    /// The files kept, each an artifact, by what it is called and where its commands find it.
    kept: Vec<(oath_core::ids::ArtifactId, String, Option<String>)>,
    news: Vec<String>,
    /// What was found of the checks of each page the agent serves, and whether all of them held.
    checks: Vec<(BrowserId, String, bool)>,
    /// Whether anything was done on a page.
    acted: bool,
    /// Whether a step was done that may have changed what is in view.
    did: bool,
    /// The other sites a page its person signed in through was at, and was read there.
    through: Vec<String>,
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
            as_them_at,
            files,
            takes_images,
            image_side,
            asks_again,
        } = ready;
        let worker = self.worker(context);
        let _one_at_a_time = worker.list.lock().await;
        let _listing = Listing::of(&worker, sites, as_them_at.clone());
        if asks_again {
            self.browsers.asks_whom_again(&worker).await;
        }
        let mut doing = List {
            of: self,
            worker: &worker,
            context,
            as_them_at,
            image_side,
            reads: files.map(Arc::new),
            calls,
            stop,
            told: Vec::new(),
            pictures: Vec::new(),
            kept: Vec::new(),
            news: Vec::new(),
            checks: Vec::new(),
            acted: false,
            did: false,
            through: Vec::new(),
        };
        let went = doing.went().await;
        let given_back = || worker.given_back.load(Ordering::SeqCst);
        let mut began = given_back();
        let count = steps.len();
        let written: Vec<Value> = steps.iter().map(|(_, written)| written.clone()).collect();
        let mut last_reads = false;
        let mut done = 0;
        let mut cut = None;
        for (before, (step, _)) in steps.iter().enumerate() {
            let at = before + 1;
            *lock(&worker.used) = Instant::now();
            let name = step.name();
            doing.did |= step.tells();
            last_reads = matches!(name, "read_page" | "find" | "get_page_text");
            // Its person may have it: the step waits until they give it back.
            let at_it = doing.until_it_is_its_own().await;
            if before == 0 {
                began = given_back();
            }
            let came = match at_it {
                Err(why) => Err(why),
                Ok(_) if given_back() != began => Err(Cut::Said(
                    "your person took the browser over before this and has given it back; read \
                     the page again before you go on"
                        .to_owned(),
                )),
                Ok(_at_it) => {
                    *lock(&worker.doing) = Some(oath_core::browser::in_words(&written[before]));
                    let came = doing.one(step, &written[before..]).await;
                    *lock(&worker.doing) = None;
                    came
                }
            };
            let why = match came {
                Ok(came) => {
                    let held = came.held;
                    doing.tell(at, name, came).await;
                    if held != Some(false) {
                        done = at;
                        continue;
                    }
                    break;
                }
                Err(ref why) if matches!(name, "expect") && !matches!(why, Cut::Stopped) => {
                    // What could not be told to hold does not.
                    doing.not_held().await;
                    match came {
                        Err(Cut::Said(why)) => format!("not done: {why}"),
                        Err(Cut::Gone(why)) => why,
                        _ => "stopped".to_owned(),
                    }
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

    /// The name of the site it is done at as its person, where it is.
    fn as_them(&self) -> Option<&str> {
        self.as_them_at.as_ref().map(|site| site.name.as_str())
    }

    /// The browser for `which` pages, if it runs.
    async fn running(&mut self, which: BrowserPages) -> Option<Arc<Pages>> {
        let open = self.worker.open.lock().await;
        let live = open.of(which, self.as_them())?;
        live.pages.pictures_within(self.image_side);
        Some(Arc::clone(&live.pages))
    }

    /// The browser for `which` pages, started where it does not run.
    async fn browser(&mut self, which: BrowserPages) -> Result<Arc<Pages>, Cut> {
        // A place is waited for with nothing of its agent's held, so that its person sees and ends
        // what runs meanwhile, and stops the waiting.
        let runs = self
            .running(which)
            .await
            .is_some_and(|pages| !pages.is_gone());
        let place = if runs {
            None
        } else {
            let browsers = self.of.browsers.clone();
            Some(tokio::select! {
                place = browsers.place() => place?,
                () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
            })
        };
        let mut open = self.worker.open.lock().await;
        let at = self.as_them_at.clone();
        if let Some(live) = open.take(which, self.as_them()) {
            // One whose person signed out there, or in again, has a sign-in that is no more.
            let ended = match &live.taken {
                _ if live.pages.is_gone() => Some(BrowserEndReason::Crashed),
                Some(taken) if !self.is_still(taken) => Some(BrowserEndReason::Finished),
                _ => None,
            };
            let Some(reason) = ended else {
                let pages = Arc::clone(&live.pages);
                open.put(which, at.as_ref(), live);
                return Ok(pages);
            };
            let was_there = reason == BrowserEndReason::Crashed;
            self.of
                .browsers
                .close(self.context.session_id, self.context.agent_id, live, reason)
                .await;
            if was_there {
                self.news.push(
                    "the browser had ended, and its pages with it; it is started anew".into(),
                );
            }
            let next = self.of.browsers.0.supervisor.next_process_id();
            let mut known = lock(&self.worker.known);
            known.is_another(which, next);
            if let Some(at) = &at {
                // What its person gave over was that one, and not the next.
                known.handed_over.remove(&at.name);
                known.with_it.remove(&at.name);
            }
        }
        let place = match place {
            Some(place) => place,
            None => self.of.browsers.place().await?,
        };
        let live = self
            .of
            .browsers
            .start(
                self.worker,
                self.context,
                &self.of.root,
                &self.of.loopback,
                which,
                place,
            )
            .await;
        let live = match live {
            Ok(live) => live,
            Err(why) => {
                // The next that is tried is another process.
                let next = self.of.browsers.0.supervisor.next_process_id();
                lock(&self.worker.known).is_another(which, next);
                return Err(why.into());
            }
        };
        let pages = Arc::clone(&live.pages);
        open.put(which, at.as_ref(), live);
        Ok(pages)
    }

    fn is_still(&self, taken: &super::sites::Taken) -> bool {
        let sites = self.of.browsers.0.sites.as_ref();
        sites.is_some_and(|sites| sites.is_still(&taken.record))
    }

    /// Wait until none of its browsers is in its person's hands, and hold them off while the step
    /// is done.
    async fn until_it_is_its_own(&mut self) -> Result<tokio::sync::OwnedMutexGuard<()>, Cut> {
        let step = Arc::clone(&self.worker.step);
        if let Ok(at_it) = Arc::clone(&step).try_lock_owned() {
            return Ok(at_it);
        }
        // Theirs is no time of the agent's.
        self.calls.waits_for_its_person(true);
        let came = tokio::select! {
            at_it = step.lock_owned() => Ok(at_it),
            () = stopped(Some(self.stop.clone())) => Err(Cut::Stopped),
        };
        self.calls.waits_for_its_person(false);
        came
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
            .map_err(|HostCallError { message, .. }| {
                // Whoever stops the work answers nothing by it, though what was asked fails.
                if *self.stop.borrow() {
                    Cut::Stopped
                } else {
                    Cut::Said(message)
                }
            })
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

    /// Hold the browser for `which` pages to the hosts these had, before a script of the agent's runs
    /// in one: it could otherwise send what it finds anywhere.
    async fn freeze(&mut self, which: BrowserPages) {
        let mut open = self.worker.open.lock().await;
        for (_, live) in open.at_sites().filter(|(of, _)| *of == which) {
            if self.of.browsers.0.held.now().browser.loads {
                live.gateway.loads(Loads::WhatItHad);
                live.frozen = true;
            }
        }
    }

    /// Let its pages load what they need again, once none is there that such a script ran in.
    async fn thaw(&mut self) {
        let mut open = self.worker.open.lock().await;
        for (_, live) in open.at_sites() {
            if live.frozen && !live.pages.scripted() {
                live.gateway.loads(Loads::Anything);
                live.frozen = false;
            }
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
        open.of(which, self.as_them())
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

    /// How what is kept of its pages is classed: where its person is signed in it is theirs, as
    /// what a private integration answers is, and goes to nobody for it. Their agent's model may
    /// look at it all the same: the yes that lets it read there says so.
    const fn classed(&self) -> oath_core::sensitivity::Sensitivity {
        if self.as_them_at.is_some() {
            oath_core::sensitivity::Sensitivity::Sensitive
        } else {
            oath_core::sensitivity::Sensitivity::Normal
        }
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
                PutRequest::new(oath_core::artifact::ArtifactKind::Blob, &media_type)
                    .sensitivity(self.classed())
                    .shown_by_yes(self.as_them_at.is_some()),
            )
            .map_err(|error| Cut::Said(format!("it was not kept: {error}")))?;
        let mut told = format!("kept {name}, {} bytes, as {}", bytes.len(), kept.id);
        let mut there = None;
        if self.of.runs_commands {
            let shared = match &self.of.loopback {
                Loopback::Program(shared) => Some(shared.clone()),
                Loopback::Agent(Some(own)) => own.get().await.ok(),
                Loopback::Agent(None) => None,
            };
            match shared.map(|shared| shared.leave(&name, &bytes)) {
                Some(Ok(at)) => {
                    told.push_str(&format!(", and at {at} for your commands"));
                    there = Some(at);
                }
                Some(Err(error)) => tracing::warn!(%error, "a page's file was not left in /tmp"),
                None => {}
            }
        }
        self.kept.push((kept.id, name, there));
        Ok(told)
    }

    /// Do the first of `written`, which is `step`.
    async fn one(&mut self, step: &Step, written: &[Value]) -> Result<Done, Cut> {
        if self.as_them_at.is_some() {
            return self.one_as_them(step, written).await;
        }
        if let Step::OpenFile { .. } = step {
            let reads = self.reads()?;
            if let Some(project) = &self.worker.project {
                *lock(&project.under) = Some(reads);
            }
            let pages = self.browser(BrowserPages::Own).await?;
            lock(&self.worker.known).here = BrowserPages::Own;
            return self.by_hand(&pages, BrowserPages::Own, step, written).await;
        }
        if let Step::LoadExtension { .. } = step {
            let pages = self.browser(BrowserPages::Own).await?;
            self.calls.dispatched(Vec::new())?;
            self.acted = true;
            let step = self.with_files(step, BrowserPages::Own).await?;
            let Some(step) = step else {
                unreachable!("it names a folder")
            };
            return self
                .by_hand(&pages, BrowserPages::Own, &step, written)
                .await;
        }
        // A link is gone along as to any other address, once it is known where it leads.
        if let Step::Follow { reference } = step {
            let which = self.here();
            let Some(pages) = self.running(which).await else {
                return Err(Cut::Said(
                    "no page is open; open one with navigate".to_owned(),
                ));
            };
            let to = tokio::select! {
                to = pages.leads_to(reference) => to,
                () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
            };
            let to = match to {
                Ok(to) => to,
                Err(Stopped::Said(why)) => return Err(Cut::Said(why)),
                Err(asks @ (Stopped::Sends(_) | Stopped::Reaches(_))) => {
                    // The link is of the page that is there once that was said of, if any is.
                    let before = self.first(&pages, which, asks, written).await?;
                    return Err(Cut::Said(format!(
                        "{before}\nthe link was not gone along: read the page again"
                    )));
                }
                Err(_) => {
                    return Err(Cut::Said("the page went elsewhere meanwhile".to_owned()));
                }
            };
            let mut written = written.to_vec();
            written[0] = json!({ "do": "navigate", "url": to });
            return Box::pin(self.one(&Step::Navigate { url: to }, &written)).await;
        }
        // A step that names where to go is done in the browser for there.
        if let Some(to) = leads(step).map_err(Cut::Said)? {
            let which = match to.leads {
                Leads::Own => BrowserPages::Own,
                Leads::Web => {
                    self.go(&to, written).await?;
                    goes_to(&Site::of(&to.host, to.port).map_err(Cut::Said)?)
                }
            };
            let pages = self.browser(which).await?;
            lock(&self.worker.known).here = which;
            // What a script of the agent's left in this tab is gone before the tab goes on, once
            // what its page would send was said of.
            let mut before = String::new();
            if is_at_sites(which) && matches!(step, Step::Navigate { .. }) {
                loop {
                    match pages.leave_the_script().await {
                        Ok(()) => break,
                        Err(Stopped::Said(why)) => return Err(Cut::Said(why)),
                        Err(asks @ Stopped::Sends(_)) => {
                            before = self.first(&pages, which, asks, written).await?;
                        }
                        Err(other) => return Err(Cut::Gone(format!("{other:?}"))),
                    }
                }
                self.thaw().await;
            }
            let came = self.by_hand(&pages, which, step, written).await;
            if before.is_empty() {
                return came;
            }
            // What was sent is told of whatever came of the step.
            return match came {
                Ok(mut done) => {
                    done.told = format!("{before}\n{}", done.told);
                    Ok(done)
                }
                Err(Cut::Said(why)) => Err(Cut::Said(format!("{before}\n{why}"))),
                Err(Cut::Gone(why)) => Err(Cut::Gone(format!("{before}\n{why}"))),
                Err(Cut::Stopped) => Err(Cut::Stopped),
            };
        }
        // A tab is gone to by its name, whichever browser it is in.
        let which = match step {
            Step::SwitchTab { tab } | Step::CloseTab { tab: Some(tab) } => {
                match tab.split('-').next() {
                    Some("web") => BrowserPages::Web,
                    Some("net") => BrowserPages::Near,
                    _ => BrowserPages::Own,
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
            // It tells the page something all the same: that a pointer moved. An empty one it tells
            // nobody.
            if step.tells()
                && is_at_sites(which)
                && let Ok(here) = oath_browser::address::read(&pages.at())
                && !lock(&self.worker.known).is_cleared(&here.host)
            {
                self.go(&here, written).await?;
            }
            self.with_files(step, which).await?;
            return self.by_hand(&pages, which, step, written).await;
        }
        self.calls.dispatched(Vec::new())?;
        self.acted = true;
        if which == BrowserPages::Own {
            let with_files = self.with_files(step, which).await?;
            let step = with_files.as_ref().unwrap_or(step);
            return self.by_hand(&pages, which, step, written).await;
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
            self.freeze(which).await;
        }
        let came = self
            .ask("do", json!({ "step": written[0], "at": pages.is_at() }))
            .await?;
        self.done(&pages, which, came_back(&came), written).await
    }

    /// Do the first of `written`, which is `step`, in the browser signed in as its person.
    async fn one_as_them(&mut self, step: &Step, written: &[Value]) -> Result<Done, Cut> {
        let done = self.done_as_them(step, written).await;
        if let (Some(site), Some(pages)) = (
            self.as_them_at.clone(),
            self.running(BrowserPages::SignedIn).await,
        ) {
            let at = super::read_at(&pages.at(), &site);
            if !self.through.contains(&at) {
                self.through.push(at);
            }
        }
        done
    }

    async fn done_as_them(&mut self, step: &Step, written: &[Value]) -> Result<Done, Cut> {
        let which = BrowserPages::SignedIn;
        if matches!(step, Step::ListTabs {}) {
            return Ok(self.tabs().await);
        }
        let opens = matches!(step, Step::NewTab { .. }) || leads(step).is_ok_and(|to| to.is_some());
        let pages = match self.running(which).await {
            Some(pages) if !pages.is_gone() && !opens => pages,
            _ if opens => {
                let pages = self.browser(which).await?;
                if let Some(at) = self.as_them_at.clone() {
                    self.of.browsers.go_on_at(self.worker, &at).await?;
                }
                pages
            }
            Some(_) => {
                return Err(Cut::Gone(
                    "the browser has ended, and its pages with it; open them again with navigate"
                        .to_owned(),
                ));
            }
            None => {
                return Err(Cut::Said(
                    "no page is open there; open one with navigate".to_owned(),
                ));
            }
        };
        if !step.acts() {
            self.with_files(step, which).await?;
            return self.by_hand(&pages, which, step, written).await;
        }
        self.calls.dispatched(Vec::new())?;
        self.acted = true;
        if let Some(Step::FileUpload { paths, .. }) = self.with_files(step, which).await? {
            lock(&self.worker.known).given = Some(paths);
        }
        let came = self
            .ask("do", json!({ "step": written[0], "at": pages.is_at() }))
            .await?;
        self.done(&pages, which, came_back(&came), written).await
    }

    /// Have what `asks` be said of before the first of `written` is begun, and give what became of it.
    async fn first(
        &mut self,
        pages: &Pages,
        which: BrowserPages,
        asks: Stopped,
        written: &[Value],
    ) -> Result<String, Cut> {
        match self.done(pages, which, Err(asks), written).await {
            Ok(done) => Ok(done.told),
            Err(Cut::Said(why)) => Ok(why),
            Err(cut) => Err(cut),
        }
    }

    /// Do `step` in `pages`, those of `which`, for as long as nobody stops it.
    async fn by_hand(
        &mut self,
        pages: &Pages,
        which: BrowserPages,
        step: &Step,
        written: &[Value],
    ) -> Result<Done, Cut> {
        let came = tokio::select! {
            came = pages.step(step) => came,
            () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
        };
        self.done(pages, which, came, written).await
    }

    /// See a step, the first of `written`, through: where it leads elsewhere, its page is held
    /// until it is known whether it may go, and what it would send as its person until it is known
    /// whether that may be.
    async fn done(
        &mut self,
        pages: &Pages,
        which: BrowserPages,
        mut came: Result<Done, Stopped>,
        written: &[Value],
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
                        if let Some(about) = done.about.take() {
                            done.told = format!("{}\n{about}\n", done.told);
                        }
                    }
                    return Ok(done);
                }
                Err(Stopped::Said(why)) => return Err(Cut::Said(why)),
                Err(Stopped::Reaches(hosts)) => {
                    let may = self.may_reach(pages, &hosts, written).await;
                    if matches!(may, Err(Cut::Stopped)) {
                        pages.is_stopped();
                        return Err(Cut::Stopped);
                    }
                    let may = may.map_err(|why| match why {
                        Cut::Said(why) | Cut::Gone(why) => why,
                        Cut::Stopped => String::new(),
                    });
                    came = tokio::select! {
                        came = pages.reach(may) => came,
                        () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
                    };
                }
                Err(Stopped::Untrusted { host, why }) => {
                    self.trust(&host, &why).await?;
                    // The page that was not opened is, now that it may be.
                    let to = format!("https://{host}/");
                    let again = match oath_browser::step::read(&written[..1]) {
                        Ok(steps)
                            if matches!(steps[0], Step::Navigate { .. } | Step::NewTab { .. }) =>
                        {
                            steps.into_iter().next()
                        }
                        _ => None,
                    };
                    let again = again.unwrap_or(Step::Navigate { url: to });
                    came = tokio::select! {
                        came = pages.step(&again) => came,
                        () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
                    };
                }
                Err(Stopped::Gone) => {
                    return Err(Cut::Gone(
                        "the browser ended as it was done, and its pages with it".to_owned(),
                    ));
                }
                Err(Stopped::Sends(changes)) => {
                    let mut sends: Vec<Sent> = changes.iter().map(Sent::of).collect();
                    let after = pages.with_names(&written[0]);
                    // The page that would send them, which may not be the one the steps are at.
                    let from = sends.first().map(|sent| sent.from.clone());
                    let at = from.filter(|at| !at.is_empty());
                    let at = at.unwrap_or_else(|| pages.is_at());
                    for sent in sends.iter_mut().filter(|sent| sent.from == at) {
                        sent.from.clear();
                    }
                    let asked = json!({ "at": at, "after": after, "sends": sends,
                                        "signed_in": pages.signed_in() });
                    // It is sent in the browser whose page would, which a tab closed by its name
                    // need not be in with the steps.
                    lock(&self.worker.known).asks_of = Some(which);
                    let sent = self.ask("send", asked).await;
                    lock(&self.worker.known).asks_of = None;
                    came = match sent {
                        Ok(sent) => came_back(&sent),
                        Err(Cut::Stopped) => {
                            pages.is_stopped();
                            return Err(Cut::Stopped);
                        }
                        Err(Cut::Said(why) | Cut::Gone(why)) => tokio::select! {
                            came = pages.send_on(Said::No(why)) => came,
                            () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
                        },
                    };
                }
                Err(Stopped::Leads(to)) => {
                    let may = self.may_go(which, &to, &written[1..]).await;
                    if *self.stop.borrow() {
                        let _ = pages.go_on(&to, Err("it was stopped".to_owned())).await;
                        return Err(Cut::Stopped);
                    }
                    came = tokio::select! {
                        came = pages.go_on(&to, may) => came,
                        () = stopped(Some(self.stop.clone())) => return Err(Cut::Stopped),
                    };
                }
            }
        }
    }

    /// Whether the pages of its own may ask `hosts`, as somebody let them before or is asked now.
    async fn may_reach(
        &mut self,
        pages: &Pages,
        hosts: &[String],
        written: &[Value],
    ) -> Result<(), Cut> {
        let known = lock(&self.worker.known).own_reaches.clone();
        let is_let = |host: &String| {
            oath_browser::address::read(&format!("https://{host}"))
                .is_ok_and(|at| known.iter().any(|site| site.holds(&at.host)))
        };
        if hosts.iter().all(is_let) {
            return Ok(());
        }
        let after = pages.with_names(&written[0]);
        self.ask(
            "reach",
            json!({ "at": pages.is_at(), "after": after, "hosts": hosts }),
        )
        .await
        .map(|_| ())
    }

    /// Ask whether `host`, whose certificate is nobody's that is trusted, is trusted all the same,
    /// where it is a machine of its person's own network, by what that shows for itself.
    async fn trust(&mut self, host: &str, why: &str) -> Result<(), Cut> {
        let at = oath_browser::address::read(&format!("https://{host}")).map_err(Cut::Said)?;
        let site = Site::of(&at.host, at.port).map_err(Cut::Said)?;
        if !site.is_near() {
            return Err(Cut::Said(format!(
                "{host} was not opened: its certificate cannot be trusted ({why}), so it may be \
                 anybody's that says it is {host}"
            )));
        }
        let own = self.of.browsers.0.supervisor.own_network();
        let shows = site.certificate(own, at.port).await.map_err(|error| {
            Cut::Said(format!(
                "{host} was not opened: its certificate cannot be read: {error}"
            ))
        })?;
        self.ask(
            "trust",
            json!({ "host": host, "why": why, "certificate": shows }),
        )
        .await
        .map(|_| ())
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
        // What it leads to in the other browser is gone to there, and not from a page of this one.
        let there = Site::of(&to.host, to.port)?;
        if is_at_sites(which) && goes_to(&there) != which {
            return Err(if there.is_near() {
                format!(
                    "{} is a machine of your person's own network, which no page of the web sends \
                     anybody to; navigate there if it is wanted",
                    there.name
                )
            } else {
                format!(
                    "{} is a site of the web, which is opened in another browser than their own \
                     machines are; navigate there if it is wanted",
                    there.name
                )
            });
        }
        match self.go(to, after).await {
            Ok(()) => Ok(()),
            Err(Cut::Said(why) | Cut::Gone(why)) => Err(why),
            Err(Cut::Stopped) => Err("it was stopped".to_owned()),
        }
    }

    /// Note that a check of the page of the agent's own that is there could not be made.
    async fn not_held(&mut self) {
        if self.here() == BrowserPages::Own
            && let Some(pages) = self.running(BrowserPages::Own).await
        {
            self.checked(&pages, false).await;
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
        let of_them = [BrowserPages::Own, BrowserPages::Web, BrowserPages::Near];
        let of_them = if self.as_them_at.is_some() {
            &[BrowserPages::SignedIn][..]
        } else {
            &of_them[..]
        };
        for &which in of_them {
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

    async fn tell(&mut self, at: usize, name: &'static str, done: Done) {
        // What is long is shortened where not all fits, though it be one line.
        let long = done.told.contains('\n') || done.told.len() > LONGEST_LINE;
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
        let here = self.here();
        let pages = self.running(here).await;
        self.told.push(Part {
            step: Some((name, done.held != Some(false))),
            head,
            words,
            outside: done.from_the_page,
            found: pages.map_or_else(Vec::new, |pages| pages.named()),
        });
    }

    /// What is told of the pages without being asked for: what went wrong on them meanwhile, and
    /// what can be done on one that has just come up.
    async fn after(&mut self, went: (Option<String>, u64), last_reads: bool) {
        let which = self.here();
        self.record().await;
        if let Some(site) = &self.as_them_at
            && let Some(live) = self.worker.open.lock().await.signed_in.get_mut(&site.name)
        {
            self.of.browsers.renew(live).await;
        }
        self.leave_what_was_left().await;
        self.thaw().await;
        for news in std::mem::take(&mut *lock(&self.worker.news)) {
            self.told.push(Part::host(format!("! {news}\n")));
        }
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
                found: Vec::new(),
            });
        }
        if last_reads || pages.is_gone() {
            return;
        }
        let (head, seen) = if pages.went() != went {
            let glance = tokio::select! {
                glance = pages.glance(GLANCE) => glance,
                () = stopped(Some(self.stop.clone())) => return,
            };
            ("In view now, to be acted on:\n", glance.ok())
        } else if self.did {
            let appeared = tokio::select! {
                appeared = pages.appeared(GLANCE) => appeared,
                () = stopped(Some(self.stop.clone())) => return,
            };
            ("New in view:\n", appeared.ok().flatten())
        } else {
            return;
        };
        if let Some(words) = seen {
            self.told.push(Part {
                step: None,
                head: head.to_owned(),
                words,
                outside: which != BrowserPages::Own,
                found: pages.named(),
            });
        }
    }

    /// A site no tab is at any more is asked about again; and where the next step will be done is
    /// noted, for what it is authorized for.
    async fn leave_what_was_left(&mut self) {
        let mut open = self.worker.open.lock().await;
        let here = self.here();
        for (which, live) in open.at_sites() {
            let hosts = live.pages.tabs_at();
            let at = oath_browser::address::read(&live.pages.at())
                .ok()
                .filter(|at| at.leads == Leads::Web)
                .and_then(|at| Site::of(&at.host, at.port).ok());
            let sites = {
                let mut known = lock(&self.worker.known);
                known.sites.retain(|site| {
                    goes_to(site) != which || hosts.iter().any(|host| site.holds(host))
                });
                if which == here {
                    known.at = at.map(|at| {
                        let known = known.sites.iter().find(|site| site.name == at.name);
                        known.cloned().unwrap_or(at)
                    });
                }
                known.sites_of(which)
            };
            if let Err(error) = self.of.browsers.tell(live, &sites) {
                tracing::warn!(%error, "a browser was not held to the sites it is at");
            }
        }
    }

    /// Record where its tabs have gone and whom their pages asked since this was last done.
    async fn record(&mut self) {
        let mut open = self.worker.open.lock().await;
        let Open {
            own,
            web,
            near,
            signed_in,
        } = &mut *open;
        let all = [own, web, near].into_iter().flatten();
        for live in all.chain(signed_in.values_mut()) {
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
        let mut artifacts: Vec<_> = self.kept.iter().map(|(id, ..)| *id).collect();
        let mut viewed = Vec::new();
        let mut pictures = String::new();
        let mut shown = Vec::new();
        for (at, picture) in self.pictures.iter().enumerate() {
            let Some((facts, bytes)) = crate::files::checked("image/png", picture.bytes.clone())
            else {
                pictures.push_str(&format!(
                    "picture {}: {}, not given: it is larger than a picture may be\n",
                    at + 1,
                    picture.of
                ));
                continue;
            };
            let kept = self
                .of
                .browsers
                .0
                .artifacts
                .put(
                    &bytes,
                    PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "image/png")
                        .sensitivity(self.classed())
                        .shown_by_yes(self.as_them_at.is_some()),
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
                    )
                    .sensitivity(self.classed())
                    .shown_by_yes(self.as_them_at.is_some()),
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
            let lengths: Vec<usize> = self.told.iter().map(|part| part.words.len()).collect();
            let mut text = String::with_capacity(room);
            for (part, most) in self
                .told
                .iter()
                .zip(shares(&lengths, room.saturating_sub(fixed)))
            {
                text.push_str(&part.head);
                text.push_str(&within(&part.words, most));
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
                    json!({ "do": name, "done": done, "told": part.said(for_each),
                            "found": part.found(for_each) })
                })
                .collect::<Vec<_>>(),
            "after": after
                .iter()
                .map(|part| part.said(for_each))
                .collect::<Vec<_>>()
                .join("\n"),
            "found": after
                .iter()
                .flat_map(|part| part.found(for_each))
                .collect::<Vec<_>>(),
            "told": text.as_str(),
            "whole": kept_whole,
            "pictures": shown,
            "files": self.kept
                .iter()
                .map(|(id, name, at)| json!({ "artifact_id": id, "name": name, "path": at }))
                .collect::<Vec<_>>(),
            "outside": outside,
        });
        let mut success = Success::text(text).bounded_at(room).with_value(&value);
        if outside {
            success = success.worth(oath_core::authority::EvidenceAuthority::ExternalSource);
        }
        success.artifacts = artifacts;
        success.viewed = viewed;
        if let (Some(site), Some(operation)) = (&self.as_them_at, self.context.operation) {
            let mut read = vec![site.name.clone()];
            read.extend(self.through.iter().filter(|at| **at != site.name).cloned());
            success = success.tainted(
                read.iter()
                    .map(|at| crate::taint::Tainting::on_site(at, operation.operation_id))
                    .collect(),
            );
        }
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

/// What a call of the host's own that did a step gave back, as the step's end.
fn came_back(value: &Value) -> Result<Done, Stopped> {
    if let Some(to) = value["leads"].as_str() {
        return Err(match oath_browser::address::read(to) {
            Ok(to) => Stopped::Leads(to),
            Err(why) => Stopped::Said(why),
        });
    }
    if let Some(host) = value["untrusted"]["host"].as_str() {
        return Err(Stopped::Untrusted {
            host: host.to_owned(),
            why: (value["untrusted"]["why"].as_str())
                .unwrap_or_default()
                .to_owned(),
        });
    }
    let sends: Vec<Sent> = serde_json::from_value(value["sends"].clone()).unwrap_or_default();
    if !sends.is_empty() {
        return Err(Stopped::Sends(
            sends.into_iter().map(Sent::change).collect(),
        ));
    }
    Ok(Done {
        told: value["told"].as_str().unwrap_or_default().to_owned(),
        from_the_page: value["of_the_page"].as_bool().unwrap_or(false),
        ..Done::default()
    })
}

/// How much of `room` each of what is as long as `lengths` has: what is short is there whole, and
/// what is long shares the rest alike, so that one long reading leaves the others theirs.
fn shares(lengths: &[usize], room: usize) -> Vec<usize> {
    let mut by_length: Vec<usize> = (0..lengths.len()).collect();
    by_length.sort_by_key(|&at| lengths[at]);
    let mut shares = vec![0; lengths.len()];
    let mut left = room;
    for (before, at) in by_length.into_iter().enumerate() {
        shares[at] = lengths[at].min(left / (lengths.len() - before));
        left -= shares[at];
    }
    shares
}

/// The most that saying how much was left out takes, in bytes.
const LEFT_OUT: usize = 40;

/// As many whole lines of `text` as fit in `bytes`, and how many more there are; of a first line
/// that is longer, as much as fits.
fn within(text: &str, bytes: usize) -> Cow<'_, str> {
    if text.len() <= bytes {
        return Cow::Borrowed(text);
    }
    let mut end = bytes.saturating_sub(LEFT_OUT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let kept = text[..end].rfind('\n').map_or(end, |at| at + 1);
    let more = text[kept..].lines().count();
    let line = if text[..kept].ends_with('\n') || kept == 0 {
        ""
    } else {
        "…\n"
    };
    Cow::Owned(format!("{}{line}({more} more lines)\n", &text[..kept]))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A page's long text takes no room from what is short beside it, and what is cut says so.
    #[test]
    fn a_long_reading_leaves_the_short_ones_whole() {
        assert_eq!(
            shares(&[100, 4_000, 90_000, 0], 20_000),
            [100, 4_000, 15_900, 0]
        );
        assert_eq!(shares(&[50_000, 60_000, 10], 20_010), [10_000, 10_000, 10]);
        assert_eq!(shares(&[1, 2, 3], 100), [1, 2, 3]);
        assert!(shares(&[], 100).is_empty());

        let lines: String = (0..100).map(|n| format!("line {n}\n")).collect();
        let cut = within(&lines, 100);
        assert!(
            cut.len() <= 100 && cut.ends_with("line 7\n(92 more lines)\n"),
            "{cut}"
        );
        assert_eq!(within("short\n", 100), "short\n");
        // One long line is not left out whole.
        let long = "é".repeat(1_000);
        let cut = within(&long, 200);
        assert!(cut.len() <= 200 && cut.starts_with("éé"), "{cut}");
        assert!(cut.ends_with("…\n(1 more lines)\n"), "{cut}");
    }
}
