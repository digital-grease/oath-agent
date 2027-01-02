//! A browser, worked one step after another.
//!
//! Each step is done as a person's hand would do it: an element is brought into view and
//! pressed at a place where it is what would be pressed, keys go to what has the page's cursor,
//! and what follows is waited for as long as the page is still at it. A step that cannot be done
//! says why in words its asker can act on, and what is not done is not said to be.

mod hands;
mod making;
mod terms;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub use hands::{Button, ByHand, Felt, Handed, Pointer, Seen};
pub use terms::{Change, Kind, Said};

use base64::Engine as _;
use oath_core::text::quoted;
use serde_json::{Value, json};

use crate::address::{Address, Leads};
use crate::keys::{self, Chord, Held};
use crate::reading::{self, Asked, Meaning, Referred};
use crate::seen::{self, Layout, Rect, Thing};
use crate::state::{Level, Out, Outcome, Project, State, VIEW, Whose, host_of, stop, told_as};
use crate::step::{Expected, Filter, Given, Gravity, MOST_SECONDS, Step, Target, Way};
use crate::wire::{Fault, Wire};

/// How long a page is waited for once a step has set it going. **Provisional**: what takes
/// longer is waited for by a step of its own.
const LOADING: Duration = Duration::from_secs(15);

/// How long the rest of a page is waited for once its own document is there: frames, and what
/// it goes on asking for. **Provisional**.
const THE_REST: Duration = Duration::from_secs(4);

/// How long a page is waited for to answer before it is taken for done. **Provisional**: one whose
/// own script keeps it busy answers late, and is waited for by a step of its own.
const IS_HEARD: Duration = Duration::from_secs(1);

/// How long a page must have been still to be taken for done.
const STILL: Duration = Duration::from_millis(150);

/// The most pixels a side a picture is seen whole at by whoever says nothing of it.
/// **Provisional**: every model that is told of here sees as many.
const SEEN_WHOLE: u32 = 1_568;

/// The longest reading given at once, in bytes. **Provisional**: past it a reading is narrowed.
pub const LONGEST_READING: usize = 50_000;

/// The most elements a `find` gives.
const MOST_FOUND: usize = 20;

/// How well one's words must fit for it to be what is looked for, with nothing asked of meanings.
const CLEAR: f64 = 0.75;

/// The most of them told of those near by meaning. **Provisional**.
const MOST_MEANT: usize = 8;

/// The tallest picture of a whole page, in pixels.
const TALLEST: f64 = 10_000.0;

/// The most people but the first that tabs are opened for. **Provisional**.
const MOST_PEOPLE: usize = 10;

/// How long an element that is named is waited for. **Provisional**, as a check's.
const TO_COME_UP: Duration = Duration::from_secs(5);

/// A picture of what a page shows.
#[derive(Clone, PartialEq, Eq)]
pub struct Picture {
    /// The picture, a PNG.
    pub bytes: Vec<u8>,
    /// What of: `the view of tab-1, http://localhost:3000/`.
    pub of: String,
}

impl std::fmt::Debug for Picture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Picture({} bytes of {})", self.bytes.len(), self.of)
    }
}

/// What a step did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Done {
    /// It in words, or what it read.
    pub told: String,
    /// Whether what it tells is a page's own words.
    pub from_the_page: bool,
    /// The picture it took.
    pub picture: Option<Picture>,
    /// For a check, whether what was expected holds.
    pub held: Option<bool>,
    /// The file it made.
    pub file: Option<FileMade>,
    /// What is in that, in words.
    pub about: Option<String>,
}

/// A file a step made.
#[derive(Clone, PartialEq, Eq)]
pub enum FileMade {
    /// The whole of it.
    Bytes {
        /// What it is called.
        name: String,
        /// What it is.
        media_type: String,
        /// It.
        bytes: Vec<u8>,
    },
    /// One a page gave, in the folder the browser puts those in.
    Given {
        /// What it is called there.
        id: String,
        /// What it is called.
        name: String,
    },
}

impl std::fmt::Debug for FileMade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bytes { name, bytes, .. } => write!(f, "{name}, {} bytes", bytes.len()),
            Self::Given { name, .. } => write!(f, "{name}, given"),
        }
    }
}

impl Done {
    fn told(told: impl Into<String>) -> Self {
        Self {
            told: told.into(),
            ..Self::default()
        }
    }

    fn read(told: String) -> Self {
        Self {
            told,
            from_the_page: true,
            ..Self::default()
        }
    }
}

/// Why a step was not done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped {
    /// It could not be, for this.
    Said(String),
    /// It was, and leads here, where nobody was asked about: its page is held until whoever is
    /// to say has ([`Browser::go_on`]).
    Leads(Address),
    /// It would have its page send these, and they are held until whoever is to say has
    /// ([`Browser::send_on`]).
    Sends(Vec<Change>),
    /// It would have a page of the agent's own ask these hosts for something, and that is held
    /// until whoever is to say has ([`Browser::reach`]).
    Reaches(Vec<String>),
    /// The page is not opened: the certificate of this host is nobody's that is trusted, for this.
    /// It may be trusted ([`Browser::trust`]) and the step done again.
    Untrusted {
        /// The host, with its port where that is not the usual one.
        host: String,
        /// What is wrong with it.
        why: String,
    },
    /// The browser is gone, and its pages with it.
    Gone,
}

impl From<Fault> for Stopped {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Ended => Self::Gone,
            other => Self::Said(other.to_string()),
        }
    }
}

fn said<T>(why: impl Into<String>) -> Result<T, Stopped> {
    Err(Stopped::Said(why.into()))
}

/// One browser.
#[derive(Debug)]
pub struct Browser {
    wire: Wire,
    state: Arc<State>,
    /// The world of the host's own that its scripts run in, in each frame: they see the page as
    /// it is, and the page sees nothing of them.
    worlds: Mutex<HashMap<(String, String), i64>>,
    pointer: Mutex<(f64, f64)>,
    /// What was cut short for somebody to be asked about what its page would send, which is done
    /// again once they have answered.
    again: Mutex<Option<Again>>,
    /// How far the step being done came.
    so_far: Mutex<SoFar>,
    meaning: Option<Arc<dyn Meaning>>,
    /// The folder what pages give is put in.
    downloads: String,
}

impl Stopped {
    /// Whether its step is under way and waits for somebody to say something.
    const fn waits(&self) -> bool {
        matches!(self, Self::Leads(_) | Self::Sends(_) | Self::Reaches(_))
    }
}

/// What is to be done once somebody said of what a page would send: a check that was cut short, the
/// closing of a tab, a step that was not begun, or what is left of one that was.
#[derive(Debug)]
struct Again {
    /// None where how far it came is not known.
    step: Option<Step>,
    /// The page it is to be done on, where it is to be on that and no other.
    on: Option<(String, u64)>,
    /// Whether it is the rest of a step.
    rest: bool,
}

/// How far a step came before what its page would send stopped it.
#[derive(Debug, Default)]
struct SoFar {
    /// Whether anything was done to the page.
    begun: bool,
    /// Whether it was stopped with something of it still to do, not known what.
    cut: bool,
    /// What of it is still to do, where that is known.
    rest: Option<Step>,
}

/// A step that whoever asked for it stopped waiting for.
struct GivenUp<'a>(&'a Browser);

impl Drop for GivenUp<'_> {
    fn drop(&mut self) {
        let leaving = {
            let mut known = self.0.state.known();
            known.working = false;
            // What somebody was being asked about is asked about again.
            for held in &mut known.changing {
                held.asked = false;
            }
            known.sending = false;
            known.closing = None;
            known.departs = None;
            known.gives_up_going(&self.0.wire, |_| true);
            known.leaving.take()
        };
        if let Some(leaving) = leaving {
            stop(&self.0.wire, &leaving.request);
        }
    }
}

impl GivenUp<'_> {
    /// It was not, and came to `done`: what that waits for somebody to say is held until they do.
    fn unless(self, done: &Result<Done, Stopped>) {
        if done.as_ref().is_err_and(Stopped::waits) {
            std::mem::forget(self);
        }
    }
}

/// Where in the view a step is done.
struct Spot {
    x: f64,
    y: f64,
    /// What is there, for saying so.
    what: String,
}

impl Browser {
    /// The step `written`, each reference in it said as what it is of, so that whoever is asked
    /// about it reads what would be pressed and not what somebody calls it by.
    #[must_use]
    pub fn with_names(&self, written: &Value) -> Value {
        let mut written = written.clone();
        let known = self.state.known();
        let was = |reference: &Value| {
            let referred = known
                .here()?
                .references
                .referred(reference.as_str().unwrap_or_default())?;
            Some(referred.was.clone())
        };
        let Some(step) = written.as_object_mut() else {
            return written;
        };
        for (reference, element) in [("ref", "element"), ("to_ref", "to_element")] {
            if let Some(was) = step.get(reference).and_then(was) {
                step.remove(reference);
                step.insert(element.to_owned(), was.into());
            }
        }
        for pointed in ["target", "from"] {
            if let Some(was) = step.get(pointed).and_then(|at| was(&at["ref"])) {
                step.insert(pointed.to_owned(), was.into());
            }
        }
        written
    }

    /// Have whoever works it told `what` of it, with what comes of the next step.
    pub fn remark(&self, what: String) {
        self.state.known().news(what);
    }

    /// Work the browser at the other end of this pipe, whose pages are `whose`, by which it is held
    /// to where they go and what they send, none for a window its person signs in in; and which
    /// puts what pages give it in the folder `downloads`. Where the pages are the agent's own,
    /// `project` gives them its files.
    ///
    /// # Errors
    ///
    /// Why it could not be: it ended as it started, for one.
    pub async fn open(
        from: impl tokio::io::AsyncRead + Send + Unpin + 'static,
        to: impl tokio::io::AsyncWrite + Send + Unpin + 'static,
        whose: Option<Whose>,
        downloads: &str,
        project: Option<Arc<dyn Project>>,
    ) -> Result<Self, Fault> {
        let state = Arc::new(State::new(whose));
        state.known().project = project;
        let heard = Arc::clone(&state);
        let wire = Wire::open(from, to, move |wire, event| {
            heard.hear(wire, &event);
            State::looks_again(&heard, wire);
        });
        let browser = Self {
            wire,
            state,
            worlds: Mutex::default(),
            pointer: Mutex::new((0.0, 0.0)),
            again: Mutex::default(),
            so_far: Mutex::default(),
            meaning: None,
            downloads: downloads.to_owned(),
        };
        let started = Duration::from_secs(60);
        if whose.is_some() {
            let (method, params) = crate::state::pause_all();
            browser
                .wire
                .call_within(None, method, params, started)
                .await?;
        }
        for (method, params) in [
            (
                "Browser.setDownloadBehavior",
                json!({ "behavior": "allowAndName", "downloadPath": downloads,
                        "eventsEnabled": true }),
            ),
            (
                "Target.setAutoAttach",
                json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
            ),
            ("Target.setDiscoverTargets", json!({ "discover": true })),
        ] {
            browser
                .wire
                .call_within(None, method, params, started)
                .await?;
        }
        browser.state.known().begun = true;
        browser
            .wire
            .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await?;
        browser
            .until(started, |browser| !browser.state.known().tabs.is_empty())
            .await;
        let before = std::mem::take(&mut browser.state.known().before);
        for target in before {
            browser
                .wire
                .tell(None, "Target.closeTarget", json!({ "targetId": target }));
        }
        Ok(browser)
    }

    /// The same, finding things on a page by what they mean too, as `meaning` tells it.
    #[must_use]
    pub fn with_meaning(mut self, meaning: Option<Arc<dyn Meaning>>) -> Self {
        self.meaning = meaning;
        self
    }

    /// Whether it is gone.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        self.wire.ended()
    }

    /// End it. Its pipe closing ends it too.
    pub async fn close(&self) {
        // What waits for somebody's word is not sent as its browser goes.
        {
            let mut known = self.state.known();
            for held in std::mem::take(&mut known.changing) {
                held.fail(&self.wire);
            }
            known.gives_up_going(&self.wire, |_| true);
            for asks in std::mem::take(&mut known.by_which) {
                if let Some(request) = asks.said["requestId"].as_str() {
                    stop(&self.wire, request);
                }
            }
            if let Some(leaving) = known.leaving.take() {
                stop(&self.wire, &leaving.request);
            }
        }
        let _ = self
            .wire
            .call_within(None, "Browser.close", json!({}), Duration::from_secs(5))
            .await;
    }

    /// Whoever is shown its pictures from here on sees `most` pixels a side, where that is known.
    pub fn pictures_within(&self, most: Option<u32>) {
        self.state.known().pictures_within = most;
    }

    /// Let its pages go to `site` and to what is below its name from here on.
    pub fn allow(&self, site: &str) {
        if let Some(sites) = &mut self.state.known().sites
            && !sites.iter().any(|known| known == site)
        {
            sites.push(site.to_owned());
        }
    }

    /// Let its pages go to `sites` and what is below their names, and nowhere else.
    pub fn only(&self, sites: Vec<String>) {
        self.state.known().sites = Some(sites);
    }

    /// The hosts its tabs are at.
    #[must_use]
    pub fn tabs_at(&self) -> Vec<String> {
        self.addresses()
            .into_iter()
            .filter_map(|(_, address)| crate::address::read(&address).ok())
            .map(|address| address.host)
            .collect()
    }

    /// Each tab, with the address its page is at.
    #[must_use]
    pub fn addresses(&self) -> Vec<(String, String)> {
        self.state
            .known()
            .tabs
            .iter()
            .map(|tab| (tab.name.clone(), tab.address.clone()))
            .collect()
    }

    /// Each tab: what it is called, where it is and its title.
    #[must_use]
    pub fn shown(&self) -> Vec<(String, String, String)> {
        let known = self.state.known();
        known
            .tabs
            .iter()
            .map(|tab| {
                (
                    tab.name.clone(),
                    seen::cut(&seen::readable(&tab.address), 2_000),
                    seen::cut(&tab.title, 200),
                )
            })
            .collect()
    }

    /// Where the page steps are done on is, for telling somebody: with nothing of a sign-in in it
    /// where its person is signed in.
    #[must_use]
    pub fn is_at(&self) -> String {
        let known = self.state.known();
        known
            .here()
            .map(|tab| seen::cut(&known.told_as(&tab.address), 500))
            .unwrap_or_default()
    }

    /// Where the page steps are done on is, whole, for deciding by it.
    #[must_use]
    pub fn at(&self) -> String {
        self.state
            .known()
            .here()
            .map(|tab| seen::cut(&tab.address, 500))
            .unwrap_or_default()
    }

    /// What its pages asked anything of, each host once, since this was last asked.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self.state.known().hosts.drain().collect();
        hosts.sort();
        hosts
    }

    /// Do `step`.
    ///
    /// # Errors
    ///
    /// Why it was not done, or that it was and leads somewhere nobody was asked about.
    pub async fn step(&self, step: &Step) -> Result<Done, Stopped> {
        {
            let mut known = self.state.known();
            known.working = true;
            known.tried_again();
            known.decides(&self.wire, true);
            known.untrusted = None;
            let here = known.here().map(|tab| (tab.name.clone(), tab.documents));
            if step.acts() {
                known.acted.extend(here);
            }
        }
        if step.acts() {
            self.look_at_what_is_filled_in().await;
        }
        // One that is given up part way leaves nothing held for it.
        let given_up = GivenUp(self);
        let done = match self.leaves_before(step).await {
            Ok(()) => self.does(step, false).await,
            Err(why) => Err(why),
        };
        if !done.as_ref().is_err_and(Stopped::waits) {
            self.look_at_what_is_filled_in().await;
        }
        std::mem::forget(given_up);
        self.over(done)
    }

    /// Have what waits be said of before `step` where its page is about to be left by itself: what the
    /// step is to be done on may be gone by then.
    async fn leaves_before(&self, step: &Step) -> Result<(), Stopped> {
        *self.again() = None;
        let goes_itself = matches!(
            step,
            Step::Navigate { .. }
                | Step::OpenFile { .. }
                | Step::NewTab { .. }
                | Step::SwitchTab { .. }
                | Step::CloseTab { .. }
                | Step::ListTabs {}
                | Step::AnswerDialog { .. }
        );
        let on = {
            let known = self.state.known();
            (!goes_itself && known.is_being_left())
                .then(|| known.page_here())
                .flatten()
        };
        let Some(on) = on else { return Ok(()) };
        let settled = self.settle().await;
        if settled.as_ref().is_err_and(Stopped::waits) {
            *self.again() = Some(Again {
                step: Some(step.clone()),
                on: Some(on),
                rest: false,
            });
        }
        settled
    }

    /// Do `step`, or where it is the `rest` of one that, and note what is to be done once somebody said
    /// of what its page would send, where that stops it.
    async fn does(&self, step: &Step, rest: bool) -> Result<Done, Stopped> {
        *self.so_far() = SoFar::default();
        let on = self.state.known().page_here();
        let done = self.do_step_of(step, rest).await;
        let so_far = std::mem::take(&mut *self.so_far());
        let mut again = self.again();
        *again = None;
        if !matches!(done, Err(Stopped::Sends(_) | Stopped::Reaches(_))) {
            return done;
        }
        let what = |step: Option<Step>, on, rest| Some(Again { step, on, rest });
        *again = match step {
            Step::Expect(_) | Step::Wait { until: Some(_), .. } | Step::CloseTab { .. } => {
                what(Some(step.clone()), None, false)
            }
            // Each has gone where it goes, or has nothing left to do.
            Step::Navigate { .. }
            | Step::OpenFile { .. }
            | Step::NewTab { .. }
            | Step::SwitchTab { .. }
            | Step::ListTabs {}
            | Step::AnswerDialog { .. }
            | Step::Wait { .. } => None,
            _ if !so_far.begun => what(Some(step.clone()), on, rest),
            _ if so_far.rest.is_some() => what(so_far.rest, on, true),
            _ if so_far.cut => what(None, on, false),
            _ => None,
        };
        drop(again);
        done
    }

    fn so_far(&self) -> std::sync::MutexGuard<'_, SoFar> {
        self.so_far.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The step that is to be done again once somebody said of what its page would send.
    fn again(&self) -> std::sync::MutexGuard<'_, Option<Again>> {
        self.again.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Go on with the step that leads elsewhere, now that it is known whether its page `may`: it
    /// goes there, or stays where it was.
    ///
    /// # Errors
    ///
    /// That it stayed, and why; or as [`Self::step`].
    pub async fn go_on(&self, to: &Address, may: Result<(), String>) -> Result<Done, Stopped> {
        let given_up = GivenUp(self);
        let done = self.gone_on(to, may).await;
        given_up.unless(&done);
        done
    }

    async fn gone_on(&self, to: &Address, may: Result<(), String>) -> Result<Done, Stopped> {
        let leaving = self.state.known().leaving.take();
        let Some(leaving) = leaving else {
            // It gave up going there, or its tab is gone.
            let arrived = self.arrived().await;
            return self.over(Ok(Done::read(arrived)));
        };
        let leads = {
            let known = self.state.known();
            seen::cut(&known.told_as(&seen::tidy(&leaving.address)), 300)
        };
        if let Err(why) = may {
            stop(&self.wire, &leaving.request);
            return self.over(said(format!(
                "it leads to {leads}, and stayed where it was: {why}"
            )));
        }
        // What was said yes to is one address, and a page can have turned to another meanwhile.
        if !crate::address::read(&leaving.address).is_ok_and(|now| now == *to) {
            stop(&self.wire, &leaving.request);
            return self.over(said(format!(
                "it leads to {leads} now, which nobody was asked about, and stayed where it was"
            )));
        }
        if let Ok(address) = crate::address::read(&leaving.address) {
            self.allow(&address.host);
        }
        self.wire.tell(
            None,
            "Fetch.continueRequest",
            json!({ "requestId": leaving.request }),
        );
        {
            let mut known = self.state.known();
            let of = (known.tabs.iter())
                .find(|tab| tab.name == leaving.tab)
                .map(|tab| tab.session.clone());
            let way = Out::Asked(leaving.network.clone());
            known.is_going(of.as_deref(), way);
        }
        let settled = self.settle().await;
        let done = match settled {
            Ok(()) => Ok(Done::read(self.arrived().await)),
            Err(why) => Err(why),
        };
        self.over(done)
    }

    /// A step is over, but for one whose page is held until somebody says where it may go.
    fn over(&self, done: Result<Done, Stopped>) -> Result<Done, Stopped> {
        let leaving = {
            let mut known = self.state.known();
            if done.as_ref().is_err_and(Stopped::waits) {
                return done;
            }
            known.working = false;
            // Nobody is being asked any more, and no page is left for what they say.
            for held in &mut known.changing {
                held.asked = false;
            }
            known.departs = None;
            known.gives_up_waiting();
            // A page that came of what was done is one nothing was done on.
            known.forget_what_was_left();
            // What a page would send that nobody was asked about waits for the next step.
            let waits: Vec<String> = (known.changing.iter_mut())
                .filter_map(|held| {
                    let told = std::mem::replace(&mut held.told, true);
                    (!told).then(|| format!("{} {}", held.method, held.place()))
                })
                .collect();
            if !waits.is_empty() {
                let would = if known.is_its_own() {
                    "ask for"
                } else {
                    "send"
                };
                known.news(format!(
                    "the page would {would} {}; it waits, and is asked about with the next step",
                    waits.join(", ")
                ));
            }
            known.leaving.take()
        };
        // Where it leads that is still held was asked about by nobody.
        if let Some(leaving) = leaving {
            stop(&self.wire, &leaving.request);
        }
        done
    }

    async fn do_step_of(&self, step: &Step, rest: bool) -> Result<Done, Stopped> {
        self.stands_in_the_way(step)?;
        self.holds_to_its_terms(step)?;
        self.come_to_the_front().await;
        // What each of these does to a page is one thing with what it asks it.
        self.so_far().begun = matches!(
            step,
            Step::JavascriptExec { .. }
                | Step::Emulate { .. }
                | Step::LoadExtension { .. }
                | Step::Record { .. }
                | Step::Prepare { .. }
                | Step::Clear {}
        );
        if matches!(step, Step::Navigate { .. } | Step::OpenFile { .. }) {
            let mut known = self.state.known();
            known.departs = known.page_here();
        }
        match step {
            Step::Navigate { url } => self.navigate(url).await,
            Step::OpenFile { path } => {
                let address = crate::address::of_a_file(path).map_err(Stopped::Said)?;
                if self.state.known().project.is_none() {
                    return said("the project's files are not opened here");
                }
                let (session, _) = self.here()?;
                self.go(&session, &address).await?;
                self.settle().await?;
                Ok(Done::read(self.arrived().await))
            }
            Step::JavascriptExec { code } => self.javascript(code).await,
            Step::FileUpload { reference, paths } => self.upload(reference.as_deref(), paths).await,
            Step::Emulate { device } => self.emulate(device).await,
            Step::LoadExtension { path } => self.load_extension(path).await,
            Step::Record { what } => self.record(*what).await,
            Step::Save { what, name } => self.save(what, name.as_deref()).await,
            Step::NewTab { url, person } => self.new_tab(url.as_deref(), person.as_deref()).await,
            Step::Follow { reference } => {
                let to = self.leads_to(reference).await?;
                self.navigate(&to).await
            }
            Step::Prepare { with } => self.prepare(with).await,
            Step::Clear {} => self.clear().await,
            Step::Audit {} => self.audit().await,
            Step::SwitchTab { tab } => self.switch_tab(tab).await,
            Step::CloseTab { tab } => self.close_tab(tab.as_deref()).await,
            Step::ListTabs {} => Ok(Done::read(self.tabs())),
            Step::ReadPage {
                filter,
                reference,
                depth,
            } => {
                self.read_page(
                    *filter,
                    reference.as_deref(),
                    depth.unwrap_or(reading::DEPTH),
                )
                .await
            }
            Step::Find { query } => self.find(query).await,
            Step::GetPageText {} => {
                let (things, _) = self.things().await?;
                Ok(Done::read(shortened(reading::words(&things))))
            }
            Step::Screenshot { whole, reference } => {
                self.screenshot(*whole, reference.as_deref()).await
            }
            Step::Zoom { region } => self.zoom(*region).await,
            Step::ReadConsole { after, level } => {
                Ok(Done::read(self.read_console(*after, *level)?))
            }
            Step::ReadNetwork {
                body: Some(number), ..
            } => self.one_request(*number).await,
            Step::ReadNetwork { after, address, .. } => {
                Ok(Done::read(self.read_network(*after, address.as_deref())?))
            }
            Step::LeftClick { at, modifiers } => {
                let held = modifiers
                    .as_deref()
                    .map_or(Ok(Held::default()), keys::modifiers)
                    .map_err(Stopped::Said)?;
                self.click(at, "left", 1, held).await
            }
            Step::RightClick { at } => self.click(at, "right", 1, Held::default()).await,
            Step::MiddleClick { at } => self.click(at, "middle", 1, Held::default()).await,
            Step::DoubleClick { at } => self.click(at, "left", 2, Held::default()).await,
            Step::TripleClick { at } => self.click(at, "left", 3, Held::default()).await,
            Step::Hover { at } | Step::MouseMove { at } => {
                let spot = self.spot(at, false).await?;
                self.mouse("mouseMoved", &spot, "none", 0, Held::default())
                    .await?;
                self.settle().await?;
                Ok(Done::told(format!("the pointer is over {}", spot.what)))
            }
            Step::LeftClickDrag { from, to } => self.drag(from, to).await,
            Step::LeftMouseDown { at } => {
                let spot = self.spot(at, false).await?;
                self.mouse("mouseMoved", &spot, "none", 0, Held::default())
                    .await?;
                self.mouse("mousePressed", &spot, "left", 1, Held::default())
                    .await?;
                Ok(Done::told(format!(
                    "the left button is held on {}",
                    spot.what
                )))
            }
            Step::LeftMouseUp { at } => {
                let spot = self.spot(at, false).await?;
                self.mouse("mouseMoved", &spot, "left", 0, Held::default())
                    .await?;
                self.mouse("mouseReleased", &spot, "left", 1, Held::default())
                    .await?;
                self.settle().await?;
                Ok(Done::told(format!(
                    "the left button is let go on {}",
                    spot.what
                )))
            }
            Step::Scroll { way, amount, at } => {
                self.scroll(*way, amount.unwrap_or(3), at.as_ref()).await
            }
            Step::ScrollTo { reference } => {
                let referred = self.referred(reference).await?;
                self.bring_into_view(&referred).await?;
                self.settle().await?;
                Ok(Done::told(format!("{} is in view", referred.was)))
            }
            Step::Type { text, at, enter } => {
                let into = match at {
                    Some(at) => {
                        self.so_far().rest = Some(Step::Type {
                            text: text.clone(),
                            at: None,
                            enter: *enter,
                        });
                        Some(self.click(at, "left", 1, Held::default()).await?.told)
                    }
                    None => None,
                };
                let typed = self.type_text(text, *enter, rest).await?;
                let mut told: Vec<String> = into.into_iter().chain([typed.told]).collect();
                if *enter {
                    self.so_far().rest = None;
                    for chord in keys::read("Enter").map_err(Stopped::Said)? {
                        self.press(&chord, Duration::ZERO).await?;
                    }
                    self.settle().await?;
                    told.push("pressed Enter".to_owned());
                }
                Ok(Done {
                    told: told.join("; "),
                    ..typed
                })
            }
            Step::Key { keys, repeat } => {
                let chords = keys::read(keys).map_err(Stopped::Said)?;
                for _ in 0..repeat.unwrap_or(1) {
                    for chord in &chords {
                        self.press(chord, Duration::ZERO).await?;
                    }
                }
                self.settle().await?;
                let said: Vec<String> = chords.iter().map(ToString::to_string).collect();
                Ok(Done::told(format!("pressed {}", said.join(" "))))
            }
            Step::HoldKey { keys, seconds } => {
                let chords = keys::read(keys).map_err(Stopped::Said)?;
                for chord in &chords {
                    self.press(chord, Duration::from_secs_f64(*seconds)).await?;
                }
                self.settle().await?;
                Ok(Done::told(format!("held {keys} for {seconds} seconds")))
            }
            Step::FormInput { reference, value } => self.form_input(reference, value).await,
            Step::Wait { seconds, until } => self.wait(*seconds, until.as_ref()).await,
            Step::AnswerDialog { accept, text } => {
                self.answer_dialog(*accept, text.as_deref()).await
            }
            Step::Expect(expected) => {
                let held = self.expect(expected, expected.patience()).await?;
                Ok(match held {
                    None => Done {
                        held: Some(true),
                        ..Done::told("it holds")
                    },
                    Some(why) => Done {
                        held: Some(false),
                        from_the_page: true,
                        ..Done::told(format!("it does not hold: {why}"))
                    },
                })
            }
        }
    }

    /// Refuse `step` where something holds the page.
    fn stands_in_the_way(&self, step: &Step) -> Result<(), Stopped> {
        if self.wire.ended() {
            return Err(Stopped::Gone);
        }
        let known = self.state.known();
        let elsewhere = matches!(
            step,
            Step::NewTab { .. }
                | Step::SwitchTab { .. }
                | Step::CloseTab { .. }
                | Step::ListTabs {}
        );
        let Some(tab) = known.here() else {
            return if elsewhere {
                Ok(())
            } else {
                said("no tab is open; open one with new_tab")
            };
        };
        if elsewhere {
            return Ok(());
        }
        let answers = matches!(step, Step::AnswerDialog { .. });
        if let (Some(dialog), false) = (&tab.dialog, answers)
            && dialog.request.is_some()
        {
            return said(format!(
                "{}, which are your person's to give and never yours: ask them to take this \
                 browser over and write them there, or go on without by answer_dialog with accept \
                 false",
                dialog.message
            ));
        }
        if let (Some(dialog), false) = (&tab.dialog, answers) {
            return said(format!(
                "the page waits on a box of its own, {} {}; answer it with answer_dialog",
                dialog.kind,
                quoted(&dialog.message)
            ));
        }
        if let (Some(why), false) = (&tab.broke, matches!(step, Step::Navigate { .. })) {
            return said(format!("{why}; open it again with navigate"));
        }
        Ok(())
    }

    /// Have each page of the tab be to itself the one in front, as one a person looks at is.
    ///
    /// Asked for once, before anything is done in the tab, and seen through: a page told so as it
    /// goes elsewhere breaks the browser it is in.
    async fn come_to_the_front(&self) {
        let session = {
            let mut known = self.state.known();
            match known.here_mut() {
                Some(tab) if !tab.in_front => {
                    tab.in_front = true;
                    tab.session.clone()
                }
                _ => return,
            }
        };
        for (method, params) in [
            (
                "Emulation.setFocusEmulationEnabled",
                json!({ "enabled": true }),
            ),
            ("Runtime.evaluate", json!({ "expression": "0" })),
        ] {
            let _ = self
                .wire
                .call_within(Some(&session), method, params, Duration::from_secs(5))
                .await;
        }
    }

    // ── Speaking ───────────────────────────────────────────────────────────

    /// The session of the tab steps are done in, and its address.
    fn here(&self) -> Result<(String, String), Stopped> {
        self.state
            .known()
            .here()
            .map(|tab| (tab.session.clone(), tab.address.clone()))
            .ok_or_else(|| Stopped::Said("no tab is open; open one with new_tab".to_owned()))
    }

    /// How large the view is of the tab steps are done in.
    fn view(&self) -> (u32, u32) {
        self.state.known().here().map_or(VIEW, |tab| tab.view)
    }

    async fn call(&self, session: &str, method: &str, params: Value) -> Result<Value, Stopped> {
        let mut changes = self.state.changes();
        let call = self.wire.call(Some(session), method, params);
        tokio::pin!(call);
        loop {
            // A page about to be left answers nothing until it is known whether it may be.
            if self.state.known().is_being_left() {
                self.so_far().cut = true;
                self.settle().await?;
                return said("the page went elsewhere meanwhile; read it again");
            }
            tokio::select! {
                biased;
                answered = &mut call => return answered.map_err(Into::into),
                _ = changes.changed() => {}
            }
        }
    }

    /// Call what a page may answer with a box of its own, which holds the call: that is then
    /// what came of it.
    async fn act(&self, session: &str, method: &str, params: Value) -> Result<(), Stopped> {
        // That the pointer moves may be done again, and nothing is by it.
        self.so_far().begun |= params["type"] != "mouseMoved";
        let mut changes = self.state.changes();
        let call = self.wire.call(Some(session), method, params);
        tokio::pin!(call);
        loop {
            tokio::select! {
                biased;
                answered = &mut call => {
                    return answered.map(|_| ()).map_err(Into::into);
                }
                _ = changes.changed() => {
                    let known = self.state.known();
                    // Held too where it leads somewhere that is to be asked about.
                    if known.is_held()
                        || known.here().is_some_and(|tab| tab.dialog.is_some())
                    {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Wait until `holds`, at most `most`; whether it came to.
    async fn until(&self, most: Duration, holds: impl Fn(&Self) -> bool) -> bool {
        let mut changes = self.state.changes();
        let waiting = async {
            while !holds(self) {
                if self.wire.ended() || changes.changed().await.is_err() {
                    return false;
                }
            }
            true
        };
        tokio::time::timeout(most, waiting).await.unwrap_or(false)
    }

    /// Wait for what a step set going to be done: a page to load, what it asks for to come, and
    /// where it leads to be asked about.
    async fn settle(&self) -> Result<(), Stopped> {
        let began = Instant::now();
        let mut still: Option<Instant> = None;
        loop {
            if self.wire.ended() {
                return Err(Stopped::Gone);
            }
            let changes = self.held_changes().await;
            if !changes.is_empty() {
                return Err(self.held_for(changes));
            }
            let leads = self
                .state
                .known()
                .leaving
                .as_ref()
                .map(|leaving| leaving.address.clone());
            if let Some(leads) = leads {
                self.goes_nowhere_else(&leads)?;
                return Err(match crate::address::read(&leads) {
                    Ok(address) => Stopped::Leads(address),
                    // No page is there to go to, whatever is said.
                    Err(why) => Stopped::Said(why),
                });
            }
            let (loading, waiting, held) = {
                let known = self.state.known();
                let Some(tab) = known.here() else {
                    return Ok(());
                };
                let top = known
                    .sessions
                    .get(&tab.session)
                    .is_some_and(|of| tab.loading.contains(&of.frame));
                (
                    top,
                    !tab.loading.is_empty() || tab.waiting() > 0,
                    tab.dialog.is_some() || tab.broke.is_some(),
                )
            };
            if held {
                return Ok(());
            }
            let long = began.elapsed();
            if (loading && long > LOADING) || (!loading && long > THE_REST) {
                self.agree().await;
                return self.is_no_page();
            }
            if loading || waiting {
                still = None;
            } else if still.get_or_insert_with(Instant::now).elapsed() >= STILL {
                self.is_heard().await;
                self.agree().await;
                // On a busy machine what it set going may be heard of only as it is asked again.
                if self.is_still() {
                    let mut known = self.state.known();
                    // With nothing on its way it goes nowhere.
                    if let Some(page) = known.page_here() {
                        known.going.retain(|(going, _)| *going != page);
                    }
                    drop(known);
                    return self.is_no_page();
                }
                still = None;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Have the page itself answer something: on a busy machine what a press set going there, as a
    /// form it sends, has not begun by then, and begins before this is answered.
    async fn is_heard(&self) {
        let Ok((session, _)) = self.here() else {
            return;
        };
        let nothing = json!({});
        let answered =
            (self.wire).call_within(Some(&session), "Page.getLayoutMetrics", nothing, IS_HEARD);
        // One that is about to be left answers nothing, and is known for it.
        tokio::select! {
            _ = answered => {}
            _ = self.until(IS_HEARD, |browser| !browser.is_still()) => {}
        }
    }

    /// Whether nothing of the tab steps are done in is on its way or held.
    fn is_still(&self) -> bool {
        let known = self.state.known();
        !known.is_held()
            && (known.by_which.iter()).all(|asks| known.is_its_own() && asks.is_late())
            && known
                .here()
                .is_none_or(|tab| tab.loading.is_empty() && tab.waiting() == 0 && !tab.coming)
    }

    // ── Going ──────────────────────────────────────────────────────────────

    /// What is held as `changes` is, by whose pages these are.
    fn held_for(&self, changes: Vec<Change>) -> Stopped {
        if !self.state.known().is_its_own() {
            return Stopped::Sends(changes);
        }
        let mut hosts: Vec<String> = Vec::new();
        for host in changes.iter().filter_map(|change| host_of(&change.address)) {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        Stopped::Reaches(hosts)
    }

    /// Tell of a page that was not opened for its certificate, whichever way it was gone to.
    fn is_no_page(&self) -> Result<(), Stopped> {
        let mut known = self.state.known();
        let broken = (known.here()).is_some_and(|tab| tab.address.starts_with("chrome-error:"));
        let here = known.here.clone();
        // One that another tab met is not this step's.
        let is_its_own = |one: &mut crate::state::Untrusted| {
            broken || one.page_of.is_some() && one.page_of == here
        };
        match known.untrusted.take_if(is_its_own) {
            Some(one) => Err(Stopped::Untrusted {
                host: one.host,
                why: one.why,
            }),
            None => Ok(()),
        }
    }

    /// Where the link `which` leads.
    ///
    /// # Errors
    ///
    /// That it is none, or leads nowhere a page is.
    pub async fn leads_to(&self, which: &str) -> Result<String, Stopped> {
        let referred = self.referred(which).await?;
        let to = self.on(&referred, LEADS, &[]).await?;
        match to.as_str().filter(|to| !to.is_empty()) {
            Some(to) => Ok(to.to_owned()),
            None => said(format!("{} leads nowhere: it is no link", referred.was)),
        }
    }

    async fn navigate(&self, url: &str) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        match url.trim() {
            "reload" => {
                let at = self.state.known().here().map(|tab| tab.address.clone());
                self.state.known().goes_to = at;
                self.act(&session, "Page.reload", json!({})).await?;
            }
            back @ ("back" | "forward") => {
                let history = self
                    .call(&session, "Page.getNavigationHistory", json!({}))
                    .await?;
                let at = history["currentIndex"].as_u64().unwrap_or_default();
                let to = if back == "back" {
                    at.checked_sub(1)
                } else {
                    Some(at + 1)
                };
                let entry = to
                    .and_then(|to| usize::try_from(to).ok())
                    .and_then(|to| history["entries"].get(to))
                    // The empty page a tab begins with is no page to go back to.
                    .filter(|entry| entry["url"] != "about:blank");
                let Some(entry) = entry else {
                    return said(format!("there is no page to go {back} to"));
                };
                self.state.known().goes_to = entry["url"].as_str().map(str::to_owned);
                self.act(
                    &session,
                    "Page.navigateToHistoryEntry",
                    json!({ "entryId": entry["id"] }),
                )
                .await?;
            }
            _ => {
                let address = crate::address::read(url).map_err(Stopped::Said)?;
                self.go(&session, &address).await?;
            }
        }
        self.settle().await?;
        Ok(Done::read(self.arrived().await))
    }

    async fn go(&self, session: &str, address: &Address) -> Result<(), Stopped> {
        {
            let mut known = self.state.known();
            known.untrusted = None;
            known.goes_to = Some(address.text.clone());
            if let Some(sign_in) = &address.sign_in {
                known.passwords.insert(address.origin(), sign_in.clone());
            }
        }
        let went = async {
            self.wire
                .call_within(
                    Some(session),
                    "Page.navigate",
                    json!({ "url": address.text }),
                    LOADING,
                )
                .await
        };
        tokio::pin!(went);
        let mut changes = self.state.changes();
        // It answers once the page answers, which may be held for a person's word.
        let went = loop {
            tokio::select! {
                biased;
                went = &mut went => break went,
                _ = changes.changed() => {
                    let held = {
                        let known = self.state.known();
                        known.is_held()
                            || known.here().is_some_and(|tab| tab.dialog.is_some())
                    };
                    if held {
                        return self.settle().await;
                    }
                }
            }
        };
        match went {
            Ok(went) => match went["errorText"].as_str() {
                // One that is a file to keep opens no page.
                Some(_) if went["isDownload"].as_bool() == Some(true) => Ok(()),
                Some(_) if let Some(one) = self.state.known().untrusted.take() => {
                    let (host, why) = (one.host, one.why);
                    Err(Stopped::Untrusted { host, why })
                }
                Some(why) => said(format!(
                    "{} could not be opened: {}",
                    address.text,
                    in_words(why, address)
                )),
                None => Ok(()),
            },
            Err(Fault::Slow(_)) => said(format!(
                "{} has not answered in {} seconds; it may still come: wait for it, or go \
                 elsewhere",
                address.text,
                LOADING.as_secs()
            )),
            Err(fault) => Err(fault.into()),
        }
    }

    /// Have what is known of the tab be what the browser has: a page says where it is itself, and
    /// one that came up as another process went may not have been heard.
    async fn agree(&self) {
        let target = self.state.known().here().map(|tab| tab.target.clone());
        let Some(target) = target else { return };
        let info = self
            .wire
            .call_within(
                None,
                "Target.getTargetInfo",
                json!({ "targetId": target }),
                Duration::from_secs(5),
            )
            .await
            .unwrap_or_default();
        let info = &info["targetInfo"];
        let mut known = self.state.known();
        let Some(tab) = known.tabs.iter_mut().find(|tab| tab.target == target) else {
            return;
        };
        if let Some(title) = info["title"].as_str() {
            tab.title = seen::tidy(title);
        }
        // One that is still to come is named before it is there.
        if let Some(address) = info["url"].as_str()
            && !address.is_empty()
            && !tab.coming
            && address != tab.address
        {
            // It may be the same page at another address: what ran in it still may.
            tab.turned_to(address);
        }
    }

    /// Where the tab is now.
    async fn arrived(&self) -> String {
        self.agree().await;
        let known = self.state.known();
        let Some(tab) = known.here() else {
            return "no tab is open".to_owned();
        };
        let address = seen::cut(&known.told_as(&tab.address), 500);
        // One with no title is called by its address.
        if tab.title.is_empty() || address.ends_with(tab.title.as_str()) {
            format!("at {address}")
        } else {
            format!("at {address}, {}", quoted(&seen::cut(&tab.title, 200)))
        }
    }

    async fn new_tab(&self, url: Option<&str>, person: Option<&str>) -> Result<Done, Stopped> {
        let address = url
            .map(crate::address::read)
            .transpose()
            .map_err(Stopped::Said)?;
        if self.state.known().tabs.len() >= crate::state::MOST_TABS {
            return said("as many tabs are open as there may be; close one");
        }
        let mut wanted = json!({ "url": "about:blank" });
        if let Some(person) = person {
            wanted["browserContextId"] = self.context_of(person).await?.into();
        }
        let made = self.wire.call(None, "Target.createTarget", wanted).await?;
        let target = made["targetId"].as_str().unwrap_or_default().to_owned();
        let there = |browser: &Self| {
            browser
                .state
                .known()
                .tabs
                .iter()
                .find(|tab| tab.target == target)
                .map(|tab| tab.name.clone())
        };
        self.until(Duration::from_secs(10), |browser| there(browser).is_some())
            .await;
        let Some(name) = there(self) else {
            return said("the browser opened no tab");
        };
        self.state.known().here = Some(name.clone());
        self.come_to_the_front().await;
        if let Some(address) = address {
            let (session, _) = self.here()?;
            self.go(&session, &address).await?;
            self.settle().await?;
            return Ok(Done::read(format!(
                "{name} is open, {}",
                self.arrived().await
            )));
        }
        Ok(Done::told(format!("{name} is open")))
    }

    /// What the browser calls `person`, whose tabs share nothing sites keep with anybody else's.
    async fn context_of(&self, person: &str) -> Result<String, Stopped> {
        {
            let known = self.state.known();
            if let Some((context, _)) = known.contexts.iter().find(|(_, of)| of == person) {
                return Ok(context.clone());
            }
            if known.contexts.len() >= MOST_PEOPLE {
                return said(format!("tabs are opened for {MOST_PEOPLE} others at most"));
            }
        }
        let made = self
            .wire
            .call(None, "Target.createBrowserContext", json!({}))
            .await?;
        let context = made["browserContextId"].as_str().unwrap_or_default();
        self.wire
            .call(
                None,
                "Browser.setDownloadBehavior",
                json!({ "behavior": "allowAndName", "downloadPath": self.downloads,
                        "eventsEnabled": true, "browserContextId": context }),
            )
            .await?;
        (self.state.known().contexts).push((context.to_owned(), person.to_owned()));
        Ok(context.to_owned())
    }

    /// Forget what sites keep in the tab, for whoever it is.
    async fn clear(&self) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        let (context, origins) = {
            let known = self.state.known();
            let context = known.here().and_then(|tab| tab.context.clone());
            (context, known.origins.clone())
        };
        let of = match &context {
            Some((context, _)) => json!({ "browserContextId": context }),
            None => json!({}),
        };
        self.wire.call(None, "Storage.clearCookies", of).await?;
        for origin in &origins {
            self.act(
                &session,
                "Storage.clearDataForOrigin",
                json!({ "origin": origin, "storageTypes": "all" }),
            )
            .await?;
        }
        self.act(&session, "Network.clearBrowserCache", json!({}))
            .await?;
        self.state.known().passwords.clear();
        Ok(Done::told(
            "forgotten: every cookie and all that sites stored here; a page that is open is as \
             it was until it is loaded again",
        ))
    }

    async fn switch_tab(&self, tab: &str) -> Result<Done, Stopped> {
        {
            let mut known = self.state.known();
            if !known.tabs.iter().any(|known| known.name == tab) {
                let open: Vec<&str> = known.tabs.iter().map(|tab| tab.name.as_str()).collect();
                return said(format!("no tab is called {tab}; open: {}", open.join(", ")));
            }
            known.here = Some(tab.to_owned());
        }
        Ok(Done::read(format!("in {tab}, {}", self.arrived().await)))
    }

    async fn close_tab(&self, tab: Option<&str>) -> Result<Done, Stopped> {
        let (name, target) = {
            let known = self.state.known();
            let found = match tab {
                Some(tab) => known.tabs.iter().find(|known| known.name == tab),
                None => known.here(),
            };
            match found {
                Some(tab) => (tab.name.clone(), tab.target.clone()),
                None => return said("no such tab is open"),
            }
        };
        self.said_of_first(&name).await?;
        self.wire
            .call(None, "Target.closeTarget", json!({ "targetId": target }))
            .await?;
        self.until(Duration::from_secs(5), |browser| {
            browser
                .state
                .known()
                .tabs
                .iter()
                .all(|tab| tab.name != name)
        })
        .await;
        Ok(Done::told(format!("{name} is closed")))
    }

    /// The tabs that are open, one on a line, the one steps are done in marked.
    #[must_use]
    pub fn tabs(&self) -> String {
        let known = self.state.known();
        if known.tabs.is_empty() {
            return "no tab is open".to_owned();
        }
        known
            .tabs
            .iter()
            .map(|tab| {
                format!(
                    "{}{}{} {} {}",
                    if known.here.as_deref() == Some(&tab.name) {
                        "* "
                    } else {
                        "  "
                    },
                    tab.name,
                    (tab.context.as_ref())
                        .map_or_else(String::new, |(_, person)| format!(" ({person}'s)")),
                    seen::cut(&known.told_as(&tab.address), 200),
                    quoted(&seen::cut(&tab.title, 100)),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    // ── Reading ────────────────────────────────────────────────────────────

    /// What the tab's page shows, its frames in their places, and its address.
    async fn things(&self) -> Result<(Vec<Thing>, String), Stopped> {
        let (top, address) = self.here()?;
        let view = self.view();
        // Each page or frame of a process of its own, after the one it is in.
        let sessions: Vec<(String, String, Option<String>)> = {
            let known = self.state.known();
            let Some(tab) = known.here() else {
                return said("no tab is open");
            };
            let of_it: Vec<_> = known
                .sessions
                .iter()
                .filter(|(_, of)| of.tab == tab.name && !of.works)
                .map(|(session, of)| (session.clone(), of.frame.clone(), of.parent.clone()))
                .collect();
            in_order(&top, of_it)
        };
        let mut things: Vec<Thing> = Vec::new();
        let mut layouts: HashMap<String, Layout> = HashMap::new();
        for (session, frame, parent) in sessions {
            let window = match &parent {
                None => Some(Rect {
                    left: 0.0,
                    top: 0.0,
                    right: f64::from(view.0),
                    bottom: f64::from(view.1),
                }),
                Some(parent) => match self.owner(parent, &frame).await {
                    Some(owner) => layouts
                        .get(parent)
                        .and_then(|layout| layout.inside(owner))
                        .filter(|window| window.is_something()),
                    None => None,
                },
            };
            let Some(window) = window else { continue };
            // A frame that goes as it is read is not there.
            let read = self.things_of(&session, &frame, window).await;
            let (layout, of_it) = match read {
                Ok(read) => read,
                Err(Stopped::Gone) => return Err(Stopped::Gone),
                Err(why) if parent.is_none() => return Err(why),
                Err(_) => continue,
            };
            layouts.insert(session.clone(), layout);
            match &parent {
                None => things = of_it,
                Some(parent) => {
                    if let Some(owner) = self.owner(parent, &frame).await {
                        seen::put_in(&mut things, parent, owner, of_it);
                    }
                }
            }
        }
        seen::mark_labels(&mut things, &|session, element, name| {
            layouts
                .get(session)
                .is_some_and(|layout| layout.prompts(element, name))
        });
        Ok((things, address))
    }

    /// The browser's number for the element of `parent`'s page that `frame` is in.
    async fn owner(&self, parent: &str, frame: &str) -> Option<i64> {
        self.call(parent, "DOM.getFrameOwner", json!({ "frameId": frame }))
            .await
            .ok()?["backendNodeId"]
            .as_i64()
    }

    async fn things_of(
        &self,
        session: &str,
        frame: &str,
        window: Rect,
    ) -> Result<(Layout, Vec<Thing>), Stopped> {
        self.call(session, "DOM.enable", json!({})).await?;
        let snapshot = self
            .call(
                session,
                "DOMSnapshot.captureSnapshot",
                json!({ "computedStyles": seen::STYLES, "includeDOMRects": true,
                        "includeBlendedBackgroundColors": true }),
            )
            .await?;
        // A page may hold a hundred thousand things: they are put together beside what else is done.
        let layout = beside(move || Layout::read(&snapshot, window)).await?;
        let mut layout = Arc::new(layout);
        let frames = self.call(session, "Page.getFrameTree", json!({})).await?;
        let mut things = Vec::new();
        let mut left = vec![&frames["frameTree"]];
        while let Some(tree) = left.pop() {
            let Some(id) = tree["frame"]["id"].as_str() else {
                continue;
            };
            left.extend(tree["childFrames"].as_array().into_iter().flatten());
            let read = self
                .call(
                    session,
                    "Accessibility.getFullAXTree",
                    json!({ "frameId": id }),
                )
                .await;
            match read {
                Ok(read) => {
                    let (of, by) = (session.to_owned(), Arc::clone(&layout));
                    let called = id.to_owned();
                    let of_it = beside(move || seen::things(&of, &called, &read, &by)).await?;
                    if id == frame {
                        things = of_it;
                    } else if let Some(owner) = self.owner(session, id).await {
                        seen::put_in(&mut things, session, owner, of_it);
                    }
                }
                Err(why) if id == frame => return Err(why),
                Err(_) => {}
            }
        }
        let (of, called, by) = (session.to_owned(), frame.to_owned(), Arc::clone(&layout));
        let things = beside(move || {
            seen::put_in_the_untold(&mut things, &of, &called, &by);
            things
        })
        .await?;
        let layout = std::mem::take(Arc::make_mut(&mut layout));
        Ok((layout, things))
    }

    async fn read_page(
        &self,
        filter: Filter,
        reference: Option<&str>,
        depth: u32,
    ) -> Result<Done, Stopped> {
        let (things, address) = self.things().await?;
        let within = match reference {
            None => None,
            Some(reference) => {
                let referred = self.referred(reference).await?;
                match find_thing(&things, &referred) {
                    Some(thing) => Some(vec![thing.clone()]),
                    None => return said(gone(reference, &referred)),
                }
            }
        };
        self.was_shown(&things);
        Ok(Done::read(self.tell_whole(
            within.as_deref().unwrap_or(&things),
            &address,
            filter,
            depth.max(1),
            reference.is_some(),
        )))
    }

    fn tell(&self, things: &[Thing], address: &str, filter: Filter, depth: u32) -> String {
        self.tell_whole(things, address, filter, depth, false)
    }

    /// `things` told, addresses to their last letter where they are told `whole`.
    fn tell_whole(
        &self,
        things: &[Thing],
        address: &str,
        filter: Filter,
        depth: u32,
        whole: bool,
    ) -> String {
        let mut known = self.state.known();
        let signed_in = known.as_them().is_some();
        let Some(tab) = known.here_mut() else {
            return "no tab is open".to_owned();
        };
        let asked = Asked {
            filter,
            depth,
            address,
            whole,
            signed_in,
        };
        let (mut told, out_of_view) = reading::told(things, asked, &mut tab.references);
        if told.is_empty() {
            told = match filter {
                Filter::Interactive => "nothing in view can be acted on\n",
                _ => "the page shows nothing\n",
            }
            .to_owned();
        }
        let mut told = shortened(told);
        if out_of_view > 0 {
            told.push_str(&format!(
                "({out_of_view} more out of view: scroll, or read with filter all)\n"
            ));
        }
        told
    }

    /// The things of the page that is there which were told of since this was last asked, for code,
    /// which would else look for them among the words.
    #[must_use]
    pub fn named(&self) -> Vec<reading::Named> {
        let mut known = self.state.known();
        (known.here_mut()).map_or_else(Vec::new, |tab| tab.references.named())
    }

    /// What can be acted on in view, for whoever has not asked for it: a page that has just come
    /// up. At most `most` bytes of it.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub async fn glance(&self, most: usize) -> Result<String, Stopped> {
        let (things, address) = self.looked(self.things().await)?;
        self.was_shown(&things);
        let told = self.tell(&things, &address, Filter::Interactive, reading::DEPTH);
        Ok(shortened_to(told, most))
    }

    /// What looking between two steps came to: what the page would send meanwhile is nobody's to be
    /// asked about then, and is with the next step.
    fn looked<T>(&self, came: Result<T, Stopped>) -> Result<T, Stopped> {
        if came.as_ref().is_err_and(Stopped::waits) {
            for held in &mut self.state.known().changing {
                held.asked = false;
            }
        }
        came
    }

    /// Note what is in view, so that what comes to be there after is told from it.
    fn was_shown(&self, things: &[Thing]) {
        let now = reading::in_view(things);
        if let Some(tab) = self.state.known().here_mut() {
            tab.shown = now.into_iter().map(|(mark, _)| mark).collect();
        }
    }

    /// What has come into view on the page since it was last told what is: a box that opened, a word
    /// of what is wrong. At most `most` bytes of it; none where nothing has, or where nothing was
    /// ever told.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub async fn appeared(&self, most: usize) -> Result<Option<String>, Stopped> {
        let before = match self.state.known().here() {
            Some(tab) if !tab.shown.is_empty() => tab.shown.clone(),
            _ => return Ok(None),
        };
        let (things, address) = self.looked(self.things().await)?;
        let new: Vec<Thing> = reading::in_view(&things)
            .into_iter()
            .filter(|(mark, _)| !before.contains(mark))
            .map(|(_, thing)| Thing {
                inside: Vec::new(),
                ..thing.clone()
            })
            .collect();
        self.was_shown(&things);
        if new.is_empty() {
            return Ok(None);
        }
        let told = self.tell(&new, &address, Filter::All, 1);
        Ok(Some(shortened_to(told, most)))
    }

    async fn find(&self, query: &str) -> Result<Done, Stopped> {
        let (things, address) = self.things().await?;
        let alone = |thing: &Thing| Thing {
            inside: Vec::new(),
            ..thing.clone()
        };
        let like = reading::like(&things, query, MOST_FOUND);
        // Words that fit one well say which is meant.
        let clear = like.first().is_some_and(|(how_well, _)| *how_well >= CLEAR);
        let found: Vec<Thing> = like.iter().map(|(_, thing)| alone(thing)).collect();
        let meant: Vec<Thing> = if clear {
            Vec::new()
        } else {
            self.meant(&things, query)
                .await
                .into_iter()
                .filter(|thing| !like.iter().any(|(_, known)| std::ptr::eq(*known, *thing)))
                .map(alone)
                .collect()
        };
        let mut told = String::new();
        if !found.is_empty() {
            told = self.tell(&found, &address, Filter::All, 1);
        }
        if !meant.is_empty() {
            if !told.is_empty() {
                told.push('\n');
            }
            told.push_str("nearest by what they mean:\n");
            told.push_str(&self.tell(&meant, &address, Filter::All, 1));
        }
        if told.is_empty() {
            return Ok(Done::told(format!(
                "nothing on the page is like {}; read_page tells what there is",
                quoted(query)
            )));
        }
        Ok(Done::read(told))
    }

    /// The things of a page nearest to `query` by what they mean, the nearest first; none where
    /// nothing here tells.
    async fn meant<'t>(&self, things: &'t [Thing], query: &str) -> Vec<&'t Thing> {
        let Some(meaning) = &self.meaning else {
            return Vec::new();
        };
        let (said, things): (Vec<String>, Vec<&Thing>) = reading::meant(things).into_iter().unzip();
        if said.is_empty() {
            return Vec::new();
        }
        let near = meaning.near(query.to_owned(), said);
        let Ok(Some(near)) = tokio::time::timeout(Duration::from_secs(10), near).await else {
            return Vec::new();
        };
        let mut nearest: Vec<(f32, &Thing)> = near.into_iter().zip(things).collect();
        nearest.sort_by(|(a, _), (b, _)| b.total_cmp(a));
        // Those about as near as the nearest.
        let least = nearest.first().map_or(0.0, |(first, _)| first * 0.9);
        nearest
            .into_iter()
            .take_while(|(how_near, _)| *how_near >= least)
            .take(MOST_MEANT)
            .map(|(_, thing)| thing)
            .collect()
    }

    /// A picture of the view, of the whole page or of one element, each a pixel of the page's own to
    /// one of the picture's, whatever screen it is on: so that a place in one is a place in the
    /// other.
    async fn screenshot(&self, whole: bool, element: Option<&str>) -> Result<Done, Stopped> {
        let (session, address) = self.here()?;
        let address = seen::cut(&self.state.known().told_as(&address), 300);
        let element = match element {
            None => None,
            Some(element) => {
                let referred = self.referred(element).await?;
                self.bring_into_view(&referred).await?;
                self.settle().await?;
                Some((self.boxed(&referred).await?, referred))
            }
        };
        let metrics = self
            .call(&session, "Page.getLayoutMetrics", json!({}))
            .await?;
        let scale = self.scale();
        let (view, page) = (&metrics["cssVisualViewport"], &metrics["cssContentSize"]);
        let size = |of: &Value, name: &str, or: u32| of[name].as_f64().unwrap_or(f64::from(or));
        let (wide, high) = self.view();
        let (left, top) = (size(view, "pageX", 0), size(view, "pageY", 0));
        // Whoever is shown it tells a place by what they saw, so they see it as it is drawn.
        let of_the_view = element.is_none() && !whole;
        let most = self.state.known().pictures_within.unwrap_or(SEEN_WHOLE);
        let drawn_at = if of_the_view {
            (f64::from(most) / f64::from(wide.max(high)).max(1.0)).min(1.0)
        } else {
            1.0
        };
        let (clip, of) = if let Some((at, referred)) = &element {
            let across = (at.right - at.left).clamp(1.0, f64::from(wide).max(1.0));
            let down = (at.bottom - at.top).clamp(1.0, TALLEST);
            (
                [at.left + left, at.top + top, across, down],
                format!("{} at {address}", referred.was),
            )
        } else if whole {
            let long = size(page, "height", high);
            let of = if long > TALLEST {
                format!("the first {TALLEST} of the {long} pixels down the page at {address}")
            } else {
                format!("the page at {address}")
            };
            ([0.0, 0.0, size(page, "width", wide), long.min(TALLEST)], of)
        } else {
            (
                [left, top, f64::from(wide), f64::from(high)],
                if drawn_at < 1.0 {
                    format!(
                        "the view of {address}, {wide} by {high}, drawn smaller: a place is told as \
                         it is in the picture"
                    )
                } else {
                    format!("the view of {address}")
                },
            )
        };
        let mut params = json!({ "format": "png" });
        #[allow(clippy::float_cmp)]
        if !of_the_view || scale != 1.0 || drawn_at < 1.0 {
            params["captureBeyondViewport"] = true.into();
            params["clip"] = json!({ "x": clip[0], "y": clip[1], "width": clip[2],
                                     "height": clip[3], "scale": drawn_at / scale });
        }
        let taken = self.picture(&session, params, of).await?;
        if let Some(tab) = self.state.known().here_mut() {
            tab.pictured_at = of_the_view.then_some(drawn_at);
        }
        Ok(taken)
    }

    /// Where in the view `referred` is, whole.
    async fn boxed(&self, referred: &Referred) -> Result<Rect, Stopped> {
        let boxes = self
            .call(
                &referred.session,
                "DOM.getBoxModel",
                json!({ "backendNodeId": referred.element }),
            )
            .await?;
        let Some(corners) = corners(&boxes["model"]["border"]) else {
            return said(format!("{} takes no room on the page", referred.was));
        };
        let way = self.up(&referred.session, corners.to_vec()).await?;
        Ok(around(&way[way.len() - 1].2))
    }

    /// How many of a screen's pixels one of the page's is.
    fn scale(&self) -> f64 {
        self.state.known().here().map_or(1.0, |tab| tab.scale)
    }

    async fn zoom(&self, [left, top, right, bottom]: [f64; 4]) -> Result<Done, Stopped> {
        let (session, address) = self.here()?;
        let metrics = self
            .call(&session, "Page.getLayoutMetrics", json!({}))
            .await?;
        let view = &metrics["cssVisualViewport"];
        let (x, y) = (
            view["pageX"].as_f64().unwrap_or(0.0),
            view["pageY"].as_f64().unwrap_or(0.0),
        );
        let (width, height) = (right - left, bottom - top);
        // As large as a whole view, or four times as large.
        let view = self.view();
        let scale = (f64::from(view.0) / width)
            .min(f64::from(view.1) / height)
            .clamp(1.0, 4.0);
        self.picture(
            &session,
            json!({ "format": "png", "captureBeyondViewport": true,
                    "clip": { "x": left + x, "y": top + y, "width": width, "height": height,
                              "scale": scale / self.scale() } }),
            format!(
                "{left}, {top} to {right}, {bottom} of the view of {}",
                seen::cut(&self.state.known().told_as(&address), 300)
            ),
        )
        .await
    }

    async fn picture(&self, session: &str, params: Value, of: String) -> Result<Done, Stopped> {
        let taken = self.call(session, "Page.captureScreenshot", params).await?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(taken["data"].as_str().unwrap_or_default())
            .ok()
            .filter(|bytes| !bytes.is_empty());
        match bytes {
            Some(bytes) => Ok(Done {
                picture: Some(Picture { bytes, of }),
                ..Done::told("a picture")
            }),
            None => said("the browser gave no picture"),
        }
    }

    fn read_console(&self, after: Option<u64>, level: Option<Gravity>) -> Result<String, Stopped> {
        let mut known = self.state.known();
        let Some(tab) = known.here_mut() else {
            return said("no tab is open");
        };
        let first = tab.logged - tab.log.len() as u64 + 1;
        let from = match after {
            Some(after) => usize::try_from((after + 1).saturating_sub(first)).unwrap_or(usize::MAX),
            None => tab.log_read,
        };
        let mut lines = Vec::new();
        for (at, line) in tab.log.iter().enumerate().skip(from) {
            let is_as_grave = match level {
                None => true,
                Some(Gravity::Warning) => line.level != Level::Note,
                Some(Gravity::Error) => line.level == Level::Error,
            };
            if !is_as_grave {
                continue;
            }
            let level = match line.level {
                Level::Error => "error",
                Level::Warning => "warning",
                Level::Note => "log",
            };
            let from = line.from.as_ref().map(|from| format!(" ({from})"));
            let line = format!("{level}: {}{}", line.text, from.unwrap_or_default());
            lines.push((first + at as u64, line));
        }
        let (told, to) = numbered(&lines);
        let read = match to {
            // What did not fit is still unread.
            Some(to) => usize::try_from(to + 1 - first).unwrap_or(usize::MAX),
            None => tab.log.len(),
        };
        if after.is_none() {
            tab.log_read = read.max(tab.log_read);
        }
        Ok(if told.is_empty() {
            "the page has logged nothing of that since".to_owned()
        } else {
            told
        })
    }

    /// The request `number` as the browser names it, its session and its address.
    fn answered(&self, number: u64) -> Result<(String, String, String), Stopped> {
        self.state
            .known()
            .here()
            .and_then(|tab| tab.asked.iter().find(|request| request.number == number))
            .map(|request| {
                let (id, session) = request.id.clone();
                (id, session, request.address.clone())
            })
            .ok_or_else(|| Stopped::Said(format!("no request has the number {number}")))
    }

    /// All of the request `number`: what was sent, and what it was answered with.
    async fn one_request(&self, number: u64) -> Result<Done, Stopped> {
        let (id, session, address) = self.answered(number)?;
        let mut told = String::new();
        {
            let known = self.state.known();
            let request = (known.here())
                .and_then(|tab| tab.asked.iter().find(|request| request.number == number));
            if let Some(request) = request {
                let headers = |of: &[(String, String)]| -> String {
                    of.iter()
                        .map(|(name, says)| format!("{name}: {says}\n"))
                        .collect()
                };
                told.push_str(&format!(
                    "{} {address}\n{}",
                    request.method,
                    headers(&request.headers)
                ));
                told.push_str(&match &request.outcome {
                    Outcome::Waiting => "\nno answer yet\n".to_owned(),
                    Outcome::Answered(status, _) => {
                        format!("\n{status}\n{}", headers(&request.answered))
                    }
                    Outcome::Failed(why) => format!("\nfailed, {why}\n"),
                });
            }
        }
        let shown = |text: &str| oath_core::text::reveal_keeping_lines(text).into_owned();
        let id = json!({ "requestId": id });
        if let Ok(sent) = self
            .call(&session, "Network.getRequestPostData", id.clone())
            .await
            && let Some(sent) = sent["postData"].as_str().filter(|sent| !sent.is_empty())
            && let Some((head, rest)) = told.split_once("\n\n")
        {
            told = format!(
                "{head}\n\n{}\n\n{rest}",
                seen::cut(&shown(sent), LONGEST_READING / 4)
            );
        }
        match self.call(&session, "Network.getResponseBody", id).await {
            Err(Stopped::Gone) => return Err(Stopped::Gone),
            Err(_) => told.push_str(
                "\n(what it was answered with is not kept: it has not come, or its page is gone)\n",
            ),
            Ok(answered) => {
                let text = answered["body"].as_str().unwrap_or_default();
                told.push('\n');
                if answered["base64Encoded"].as_bool() == Some(true) {
                    told.push_str(&format!(
                        "({} bytes that are no text; save keeps them, as request-{number})\n",
                        text.len() / 4 * 3
                    ));
                } else {
                    told.push_str(&shown(text));
                }
            }
        }
        Ok(Done::read(shortened(told)))
    }

    fn read_network(&self, after: Option<u64>, holds: Option<&str>) -> Result<String, Stopped> {
        let mut known = self.state.known();
        let signed_in = known.as_them().is_some();
        let Some(tab) = known.here_mut() else {
            return said("no tab is open");
        };
        let mut lines = Vec::new();
        for request in &tab.asked {
            // One told of while it waited is told again once something came of it.
            let is_new = match (after, request.told) {
                (Some(after), _) => request.number > after,
                (None, None) => true,
                (None, Some(whole)) => !whole && request.outcome != Outcome::Waiting,
            };
            let is_asked_for = holds.is_none_or(|part| {
                crate::step::holds(&request.address, part)
                    || crate::step::holds(&seen::readable(&request.address), part)
            });
            if !is_new || !is_asked_for {
                continue;
            }
            // How long each took is no part of what they are, by which those that are alike are
            // told together.
            lines.push((
                request.number,
                format!(
                    "{} {} {}: {}{}",
                    request.method,
                    seen::cut(&told_as(&request.address, signed_in), 300),
                    request.kind,
                    match &request.outcome {
                        Outcome::Waiting => "no answer yet".to_owned(),
                        Outcome::Answered(status, kind) => format!("{status} {kind}"),
                        Outcome::Failed(why) => format!("failed, {why}"),
                    },
                    request
                        .took
                        .map(|took| format!("\u{0}{took}"))
                        .unwrap_or_default(),
                ),
            ));
        }
        let (told, to) = numbered(&lines);
        // Those that did not fit are still to be told of.
        let told_of = |number: u64| {
            to.is_none_or(|to| number <= to) && lines.iter().any(|(of, _)| *of == number)
        };
        for request in &mut tab.asked {
            if after.is_none() && told_of(request.number) {
                request.told = Some(request.outcome != Outcome::Waiting);
            }
        }
        Ok(if told.is_empty() {
            "the page has asked for nothing of that since".to_owned()
        } else {
            told
        })
    }

    // ── Acting ─────────────────────────────────────────────────────────────

    /// The element `which` is, by the reference a reading gave it or by what it is called: one that
    /// is about to come up is waited for, and one of several alike is nobody's to choose.
    async fn referred(&self, which: &str) -> Result<Referred, Stopped> {
        if reading::is_a_reference(which) {
            let known = self.state.known();
            let tab = known.here();
            return match tab.and_then(|tab| tab.references.referred(which)) {
                Some(referred) => Ok(referred.clone()),
                None if tab.is_some_and(|tab| tab.references.was_given(which)) => said(format!(
                    "{which} is of a page that is gone; read the page again for what is there now"
                )),
                None => said(format!(
                    "{which} is no reference of this tab's; read_page and find give them"
                )),
            };
        }
        let began = Instant::now();
        loop {
            let (things, address) = self.things().await?;
            let called: Vec<Thing> = reading::called_so(&things, which)
                .into_iter()
                .map(|thing| Thing {
                    inside: Vec::new(),
                    ..thing.clone()
                })
                .collect();
            match called.as_slice() {
                [one] => {
                    let mut known = self.state.known();
                    let referred = known.here_mut().and_then(|tab| {
                        let reference = tab.references.of(one)?;
                        tab.references.referred(&reference).cloned()
                    });
                    return match referred {
                        Some(referred) => Ok(referred),
                        None => said(format!("{} cannot be worked", quoted(which))),
                    };
                }
                [] if began.elapsed() < TO_COME_UP && !self.interrupted() => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                [] => {
                    return said(format!(
                        "nothing on the page is {which}; read_page tells what there is"
                    ));
                }
                several => {
                    let told = self.tell(several, &address, Filter::All, 1);
                    return said(format!(
                        "{} are {which}; say which by its `ref`:\n{}",
                        several.len(),
                        shortened_to(told, 2_000)
                    ));
                }
            }
        }
    }

    /// Run `function` on the element `referred` is of, in the host's own world beside the page.
    async fn on(
        &self,
        referred: &Referred,
        function: &str,
        arguments: &[Value],
    ) -> Result<Value, Stopped> {
        let answered = self.on_it(referred, function, arguments, true).await?;
        Ok(answered["value"].clone())
    }

    /// Run `function` on the element `referred` is of, and give what it returns as the browser
    /// knows it, where it is something.
    async fn object_of(
        &self,
        referred: &Referred,
        function: &str,
    ) -> Result<Option<String>, Stopped> {
        let answered = self.on_it(referred, function, &[], false).await?;
        Ok(answered["objectId"].as_str().map(str::to_owned))
    }

    async fn on_it(
        &self,
        referred: &Referred,
        function: &str,
        arguments: &[Value],
        by_value: bool,
    ) -> Result<Value, Stopped> {
        let at = (referred.session.clone(), referred.frame.clone());
        for again in [false, true] {
            let known = self
                .worlds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&at)
                .copied()
                .filter(|_| !again);
            let world = match known {
                Some(world) => world,
                None => {
                    let made = self
                        .call(
                            &at.0,
                            "Page.createIsolatedWorld",
                            json!({ "frameId": at.1, "worldName": "oath" }),
                        )
                        .await?;
                    let world = made["executionContextId"].as_i64().unwrap_or_default();
                    self.worlds
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(at.clone(), world);
                    world
                }
            };
            let object = self
                .call(
                    &at.0,
                    "DOM.resolveNode",
                    json!({ "backendNodeId": referred.element, "executionContextId": world }),
                )
                .await;
            let object = match object {
                Ok(object) => object["object"]["objectId"].clone(),
                Err(Stopped::Gone) => return Err(Stopped::Gone),
                // A world of a page before this one, or an element that is gone: told apart by
                // trying once more in a new one.
                Err(_) if !again => continue,
                Err(_) => {
                    return said(format!(
                        "{} is not on the page any more; read it again for what is there now",
                        referred.was
                    ));
                }
            };
            let arguments: Vec<Value> = arguments
                .iter()
                .map(|value| json!({ "value": value }))
                .collect();
            let answered = self
                .unless_a_box(self.call(
                    &at.0,
                    "Runtime.callFunctionOn",
                    json!({ "functionDeclaration": function, "objectId": object,
                            "arguments": arguments, "returnByValue": by_value,
                            "awaitPromise": true, "userGesture": true }),
                ))
                .await?;
            // A box of the page's own came of it, which holds the rest.
            let Some(answered) = answered else {
                return Ok(json!({ "value": { "how": "box" } }));
            };
            if let Some(details) = answered.get("exceptionDetails") {
                tracing::debug!(%details, "a script of the host's own failed in a page");
                return said(format!("{} could not be worked", referred.was));
            }
            return Ok(answered["result"].clone());
        }
        said(format!("{} could not be worked", referred.was))
    }

    /// What `call` comes to, or nothing where the page puts up a box that holds it.
    async fn unless_a_box(
        &self,
        call: impl Future<Output = Result<Value, Stopped>>,
    ) -> Result<Option<Value>, Stopped> {
        let mut changes = self.state.changes();
        tokio::pin!(call);
        loop {
            tokio::select! {
                biased;
                answered = &mut call => return answered.map(Some),
                _ = changes.changed() => {
                    if self.state.known().here().is_some_and(|tab| tab.dialog.is_some()) {
                        return Ok(None);
                    }
                }
            }
        }
    }

    async fn bring_into_view(&self, referred: &Referred) -> Result<(), Stopped> {
        let brought = self
            .call(
                &referred.session,
                "DOM.scrollIntoViewIfNeeded",
                json!({ "backendNodeId": referred.element }),
            )
            .await;
        match brought {
            Ok(_) => Ok(()),
            Err(Stopped::Said(why)) if why.contains("layout object") => said(format!(
                "{} is not shown now, so it cannot be worked",
                referred.was
            )),
            Err(Stopped::Said(_)) => said(format!(
                "{} is not on the page any more; read it again for what is there now",
                referred.was
            )),
            Err(other) => Err(other),
        }
    }

    /// Where the points `at`, told as `session`'s page has them, are in the view, through each frame
    /// that is another process's; and with that, for each page on the way up, where they are in it,
    /// first in the page itself.
    async fn up(
        &self,
        session: &str,
        at: Vec<(f64, f64)>,
    ) -> Result<Vec<(String, Option<i64>, Vec<(f64, f64)>)>, Stopped> {
        let mut way = vec![(session.to_owned(), None, at)];
        loop {
            let (of, _, at) = &way[way.len() - 1];
            let (frame, parent) = {
                let known = self.state.known();
                match known.sessions.get(of) {
                    Some(attached) => (attached.frame.clone(), attached.parent.clone()),
                    None => return said("what it is in is gone"),
                }
            };
            let Some(parent) = parent else {
                return Ok(way);
            };
            let Some(owner) = self.owner(&parent, &frame).await else {
                return said("what it is in is gone");
            };
            let boxes = self
                .call(
                    &parent,
                    "DOM.getBoxModel",
                    json!({ "backendNodeId": owner }),
                )
                .await?;
            let (wide, high) = self.view_of(of).await?;
            let corner = |i: usize| {
                let of = |i: usize| boxes["model"]["content"][i].as_f64().unwrap_or(0.0);
                (of(i * 2), of(i * 2 + 1))
            };
            // Its frame may be drawn smaller, larger or turned.
            let (first, across, down) = (corner(0), corner(1), corner(3));
            let through = |(x, y): &(f64, f64)| {
                let (x, y) = (x / wide.max(1.0), y / high.max(1.0));
                (
                    (down.0 - first.0).mul_add(y, (across.0 - first.0).mul_add(x, first.0)),
                    (down.1 - first.1).mul_add(y, (across.1 - first.1).mul_add(x, first.1)),
                )
            };
            let at = at.iter().map(through).collect();
            way.push((parent, Some(owner), at));
        }
    }

    /// How large the view of `session`'s page is, by its own measure.
    async fn view_of(&self, session: &str) -> Result<(f64, f64), Stopped> {
        let metrics = self
            .call(session, "Page.getLayoutMetrics", json!({}))
            .await?;
        let size = |name: &str| {
            metrics["cssLayoutViewport"][name]
                .as_f64()
                .unwrap_or_default()
        };
        Ok((size("clientWidth"), size("clientHeight")))
    }

    /// What lies over the point `at` of `session`'s page, where it is not of the frame `frame` or in
    /// one that is in it, nor the element `owner`.
    async fn lies_over(
        &self,
        session: &str,
        at: (f64, f64),
        frame: Option<&str>,
        owner: Option<i64>,
    ) -> Result<Option<String>, Stopped> {
        let metrics = self
            .call(session, "Page.getLayoutMetrics", json!({}))
            .await?;
        let scrolled = |name: &str| {
            metrics["cssLayoutViewport"][name]
                .as_f64()
                .unwrap_or_default()
        };
        #[allow(clippy::cast_possible_truncation)]
        let point = json!({ "x": (at.0 + scrolled("pageX")).round() as i64,
                            "y": (at.1 + scrolled("pageY")).round() as i64 });
        let hit = match self.call(session, "DOM.getNodeForLocation", point).await {
            Ok(hit) => hit,
            Err(Stopped::Gone) => return Err(Stopped::Gone),
            // Nothing is there but the page itself.
            Err(_) => return Ok(None),
        };
        let element = hit["backendNodeId"].as_i64();
        let of = hit["frameId"].as_str().unwrap_or_default();
        let is_it = match (owner, frame) {
            (Some(owner), _) => element == Some(owner),
            (None, Some(frame)) => of == frame || self.is_in(session, of, frame).await?,
            (None, None) => true,
        };
        let Some(element) = element.filter(|_| !is_it) else {
            return Ok(None);
        };
        let what = Referred {
            session: session.to_owned(),
            frame: of.to_owned(),
            element,
            was: "it".to_owned(),
        };
        let named = self.on(&what, NAMED, &[]).await?;
        Ok(Some(named.as_str().unwrap_or("something else").to_owned()))
    }

    /// Whether the frame `inner` is somewhere in the frame `outer`, both of `session`.
    async fn is_in(&self, session: &str, inner: &str, outer: &str) -> Result<bool, Stopped> {
        fn within(tree: &Value, inner: &str, outer: &str, inside: bool) -> bool {
            let id = tree["frame"]["id"].as_str().unwrap_or_default();
            let inside = inside || id == outer;
            (inside && id == inner)
                || (tree["childFrames"].as_array().into_iter().flatten())
                    .any(|child| within(child, inner, outer, inside))
        }
        let frames = self.call(session, "Page.getFrameTree", json!({})).await?;
        Ok(within(&frames["frameTree"], inner, outer, false))
    }

    /// Where `target` is in the view, brought into it, and nothing lying over it where it is to
    /// be `pressed`.
    async fn spot(&self, target: &Target, pressed: bool) -> Result<Spot, Stopped> {
        let reference = match target {
            Target::Place { x, y } => {
                let view = self.view();
                let drawn_at = (self.state.known().here()).map_or(Some(1.0), |tab| tab.pictured_at);
                let Some(drawn_at) = drawn_at else {
                    return said(
                        "a place is told in a picture of the view, and the last one was of more or \
                         less than that: take one of the view, or name the element",
                    );
                };
                let picture = (f64::from(view.0) * drawn_at, f64::from(view.1) * drawn_at);
                if !(0.0..picture.0).contains(x) || !(0.0..picture.1).contains(y) {
                    return said(format!(
                        "{x}, {y} is outside the view, whose picture is {:.0} by {:.0}",
                        picture.0, picture.1
                    ));
                }
                return Ok(Spot {
                    x: x / drawn_at,
                    y: y / drawn_at,
                    what: format!("{x}, {y}"),
                });
            }
            Target::Element { reference } => reference,
        };
        let referred = self.referred(reference).await?;
        self.bring_into_view(&referred).await?;
        let quads = self
            .call(
                &referred.session,
                "DOM.getContentQuads",
                json!({ "backendNodeId": referred.element }),
            )
            .await?;
        let quads: Vec<[(f64, f64); 4]> = (quads["quads"].as_array().into_iter().flatten())
            .filter_map(corners)
            .collect();
        if quads.is_empty() {
            return said(format!("{} takes no room on the page", referred.was));
        }
        // The middle of what is in view of the first part of it that is.
        let (wide, high) = self.view_of(&referred.session).await?;
        let seen = quads.iter().enumerate().find_map(|(which, quad)| {
            let whole = around(quad);
            let seen = whole.and(Rect {
                left: 0.0,
                top: 0.0,
                right: wide,
                bottom: high,
            });
            let at = |from: f64, to: f64| f64::midpoint(from, to);
            seen.is_something().then(|| {
                (
                    which,
                    whole,
                    (at(seen.left, seen.right), at(seen.top, seen.bottom)),
                )
            })
        });
        let Some((which, whole, at)) = seen else {
            return said(format!(
                "{} is outside the view, and does not come into it",
                referred.was
            ));
        };
        let part = |at: f64, from: f64, to: f64| ((at - from) / (to - from)).clamp(0.0, 1.0);
        let way = self.up(&referred.session, vec![at]).await?;
        if pressed {
            // What lies over it in its own page, and over the frame it is in, in each page above.
            let found = self
                .on(
                    &referred,
                    WHERE,
                    &[
                        json!(which),
                        json!(part(at.0, whole.left, whole.right)),
                        json!(part(at.1, whole.top, whole.bottom)),
                    ],
                )
                .await?;
            let mut over = found["over"].as_str().map(str::to_owned);
            for (of, owner, at) in &way {
                if over.is_none() {
                    let frame = owner.is_none().then_some(referred.frame.as_str());
                    over = self.lies_over(of, at[0], frame, *owner).await?;
                }
            }
            if let Some(over) = over {
                return said(format!(
                    "{} is under {}, which would be pressed in its place; close or move that first",
                    referred.was,
                    seen::cut(&seen::tidy(&over), 200)
                ));
            }
        }
        let (x, y) = way[way.len() - 1].2[0];
        let view = self.view();
        if !(0.0..f64::from(view.0)).contains(&x) || !(0.0..f64::from(view.1)).contains(&y) {
            return said(format!(
                "{} is outside the view, and does not come into it",
                referred.was
            ));
        }
        Ok(Spot {
            x,
            y,
            what: referred.was,
        })
    }

    async fn mouse(
        &self,
        what: &str,
        spot: &Spot,
        button: &str,
        count: u32,
        held: Held,
    ) -> Result<(), Stopped> {
        let (session, _) = self.here()?;
        *self.pointer.lock().unwrap_or_else(PoisonError::into_inner) = (spot.x, spot.y);
        let buttons = match (what, button) {
            ("mouseReleased", _) | (_, "none") => 0,
            (_, "right") => 2,
            (_, "middle") => 4,
            _ => 1,
        };
        self.act(
            &session,
            "Input.dispatchMouseEvent",
            json!({ "type": what, "x": spot.x, "y": spot.y, "button": button,
                    "buttons": buttons, "clickCount": count, "modifiers": held.bits() }),
        )
        .await
    }

    async fn click(
        &self,
        at: &Target,
        button: &str,
        times: u32,
        held: Held,
    ) -> Result<Done, Stopped> {
        let spot = self.spot(at, true).await?;
        self.mouse("mouseMoved", &spot, "none", 0, held).await?;
        for count in 1..=times {
            self.mouse("mousePressed", &spot, button, count, held)
                .await?;
            self.mouse("mouseReleased", &spot, button, count, held)
                .await?;
            if self.interrupted() {
                self.so_far().cut = count < times;
                break;
            }
        }
        self.settle().await?;
        let how = match (button, times) {
            ("left", 1) => "clicked",
            ("left", 2) => "double-clicked",
            ("left", _) => "triple-clicked",
            ("right", _) => "right-clicked",
            _ => "middle-clicked",
        };
        Ok(Done::told(format!("{how} {}", spot.what)))
    }

    /// Whether something now holds the page.
    fn interrupted(&self) -> bool {
        let known = self.state.known();
        known.is_held() || known.here().is_none_or(|tab| tab.dialog.is_some())
    }

    async fn drag(&self, from: &Target, to: &Target) -> Result<Done, Stopped> {
        let from = self.spot(from, true).await?;
        let to = self.spot(to, false).await?;
        let held = Held::default();
        self.mouse("mouseMoved", &from, "none", 0, held).await?;
        self.mouse("mousePressed", &from, "left", 1, held).await?;
        // As a hand goes, so that a page that follows it does.
        for part in 1..=10 {
            let part = f64::from(part) / 10.0;
            let on_the_way = Spot {
                x: (to.x - from.x).mul_add(part, from.x),
                y: (to.y - from.y).mul_add(part, from.y),
                what: String::new(),
            };
            self.mouse("mouseMoved", &on_the_way, "left", 0, held)
                .await?;
            tokio::time::sleep(Duration::from_millis(16)).await;
        }
        self.mouse("mouseReleased", &to, "left", 1, held).await?;
        self.settle().await?;
        Ok(Done::told(format!("dragged {} to {}", from.what, to.what)))
    }

    async fn scroll(&self, way: Way, amount: u32, at: Option<&Target>) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        let spot = match at {
            Some(at) => self.spot(at, false).await?,
            None => Spot {
                x: f64::from(self.view().0) / 2.0,
                y: f64::from(self.view().1) / 2.0,
                what: String::new(),
            },
        };
        let by = f64::from(amount) * 100.0;
        let (x, y) = match way {
            Way::Up => (0.0, -by),
            Way::Down => (0.0, by),
            Way::Left => (-by, 0.0),
            Way::Right => (by, 0.0),
        };
        self.act(
            &session,
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseWheel", "x": spot.x, "y": spot.y, "deltaX": x, "deltaY": y }),
        )
        .await?;
        self.settle().await?;
        let metrics = self
            .call(&session, "Page.getLayoutMetrics", json!({}))
            .await?;
        let number = |of: &str, name: &str| metrics[of][name].as_f64().unwrap_or(0.0);
        let below = number("cssContentSize", "height")
            - number("cssVisualViewport", "pageY")
            - number("cssVisualViewport", "clientHeight");
        Ok(Done::told(format!(
            "scrolled; the page is {:.0} pixels down, with {:.0} below",
            number("cssVisualViewport", "pageY"),
            below.max(0.0)
        )))
    }

    // ── Typing ─────────────────────────────────────────────────────────────

    async fn key(&self, what: &str, chord: &Chord) -> Result<(), Stopped> {
        let (session, _) = self.here()?;
        let mut params = json!({
            "type": what, "modifiers": chord.held.bits(), "key": chord.key.key,
            "code": chord.key.code, "windowsVirtualKeyCode": chord.key.number,
        });
        if what == "keyDown" {
            match chord.text() {
                Some(text) => params["text"] = text.into(),
                None => params["type"] = "rawKeyDown".into(),
            }
            // What the system's keyboard has a page do of itself, a browser told of keys alone
            // does not: the command goes with the key.
            if let Some(command) = command_of(chord) {
                params["commands"] = json!([command]);
            }
        }
        self.act(&session, "Input.dispatchKeyEvent", params).await
    }

    async fn press(&self, chord: &Chord, long: Duration) -> Result<(), Stopped> {
        let mut held = Held::default();
        let with: Vec<Chord> = chord
            .held
            .keys()
            .map(|key| {
                match key.key.as_str() {
                    "Alt" => held.alt = true,
                    "Control" => held.ctrl = true,
                    "Meta" => held.meta = true,
                    _ => held.shift = true,
                }
                Chord { held, key }
            })
            .collect();
        for key in &with {
            self.key("keyDown", key).await?;
        }
        self.key("keyDown", chord).await?;
        if !long.is_zero() && !self.interrupted() {
            tokio::time::sleep(long.min(Duration::from_secs_f64(MOST_SECONDS))).await;
        }
        if self.interrupted() {
            // Its box holds the keyboard too.
            return Ok(());
        }
        self.key("keyUp", chord).await?;
        for key in with.iter().rev() {
            self.key("keyUp", key).await?;
        }
        Ok(())
    }

    /// Type `text`, and what is left of it once its page would send something `at_once`; whether
    /// Enter is pressed after is for that to be noted with it.
    async fn type_text(&self, text: &str, enter: bool, at_once: bool) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        // Key by key where a person would, so that a page that answers each does; what is long
        // goes in at once, as if it were pasted.
        let whole = text.chars().count();
        let by_keys = whole <= 500 && !at_once;
        let mut written = String::new();
        let mut typed = 0;
        if by_keys {
            for sign in text.chars() {
                match keys::typing(sign) {
                    Some((key, shift)) if by_keys => {
                        if !written.is_empty() {
                            typed += written.chars().count();
                            self.insert(&session, &std::mem::take(&mut written)).await?;
                        }
                        if self.interrupted() {
                            break;
                        }
                        let held = Held {
                            shift,
                            ..Held::default()
                        };
                        let chord = Chord { held, key };
                        typed += 1;
                        self.key("keyDown", &chord).await?;
                        if self.interrupted() {
                            break;
                        }
                        self.key("keyUp", &chord).await?;
                    }
                    _ => written.push(sign),
                }
            }
        } else {
            text.clone_into(&mut written);
        }
        if !written.is_empty() && !self.interrupted() {
            typed += written.chars().count();
            self.insert(&session, &written).await?;
        }
        self.so_far().rest = if typed < whole {
            Some(Step::Type {
                text: text.chars().skip(typed).collect(),
                at: None,
                enter,
            })
        } else {
            enter.then(|| Step::Key {
                keys: "Enter".to_owned(),
                repeat: None,
            })
        };
        self.settle().await?;
        Ok(Done::told(if typed < whole {
            format!(
                "typed {typed} of {whole} characters, and then the page was held by what came \
                 of them"
            )
        } else {
            format!("typed {whole} characters")
        }))
    }

    async fn insert(&self, session: &str, text: &str) -> Result<(), Stopped> {
        self.act(session, "Input.insertText", json!({ "text": text }))
            .await
    }

    async fn form_input(&self, reference: &str, value: &Given) -> Result<Done, Stopped> {
        let referred = self.referred(reference).await?;
        self.bring_into_view(&referred).await?;
        let given = match value {
            Given::Ticked(ticked) => json!(ticked),
            Given::Number(number) => json!(number.to_string()),
            Given::Words(words) => json!(words),
        };
        self.so_far().begun = true;
        let came = self.on(&referred, FILL, &[given]).await?;
        match came["how"].as_str() {
            Some("done") => {}
            Some("box") => {
                return Ok(Done::told(format!(
                    "{} was given it, and the page put up a box of its own",
                    referred.was
                )));
            }
            // One that is ticked by being pressed is.
            Some("press") => {
                let at = Target::Element {
                    reference: reference.to_owned(),
                };
                self.click(&at, "left", 1, Held::default()).await?;
            }
            // One that is written in as a person writes.
            Some("write") => {
                let (session, _) = self.here()?;
                let words = match value {
                    Given::Words(words) => words.clone(),
                    Given::Number(number) => number.to_string(),
                    Given::Ticked(_) => return said("it is written in, not ticked"),
                };
                if words.is_empty() {
                    let delete = keys::read("Delete").map_err(Stopped::Said)?;
                    self.press(&delete[0], Duration::ZERO).await?;
                } else {
                    self.insert(&session, &words).await?;
                }
            }
            _ => {
                let why = came["why"].as_str().unwrap_or("it takes no such thing");
                return said(format!(
                    "{}: {}",
                    referred.was,
                    seen::cut(&seen::tidy(why), 600)
                ));
            }
        }
        self.settle().await?;
        if self.interrupted() {
            return Ok(Done::told(format!("{} is filled in", referred.was)));
        }
        let holds = self.on(&referred, HOLDS, &[]).await.ok();
        Ok(Done::read(match holds.as_ref().and_then(Value::as_str) {
            Some(holds) => format!(
                "{} now holds {}",
                referred.was,
                quoted(&seen::cut(holds, 200))
            ),
            None => format!("{} is filled in", referred.was),
        }))
    }

    async fn answer_dialog(&self, accept: bool, text: Option<&str>) -> Result<Done, Stopped> {
        let dialog = {
            let known = self.state.known();
            known.here().and_then(|tab| tab.dialog.clone())
        };
        let Some(dialog) = dialog else {
            return said("the page has put up no box to answer");
        };
        if let Some(request) = &dialog.request {
            if accept {
                return said(format!(
                    "{}, which are your person's to give: ask them to take this browser over",
                    dialog.message
                ));
            }
            self.name_and_password(request, None);
        } else {
            let mut params = json!({ "accept": accept });
            if let Some(text) = text {
                params["promptText"] = text.into();
            }
            self.wire
                .call(Some(&dialog.session), "Page.handleJavaScriptDialog", params)
                .await?;
        }
        self.until(Duration::from_secs(5), |browser| {
            browser
                .state
                .known()
                .here()
                .is_none_or(|tab| tab.dialog.as_ref() != Some(&dialog))
        })
        .await;
        self.settle().await?;
        Ok(Done::told(format!(
            "the box was answered {}",
            if accept { "yes" } else { "no" }
        )))
    }

    /// Answer the server that waits on `request` for a name and a password with `given`, or go on
    /// without.
    fn name_and_password(&self, request: &str, given: Option<(&str, &str)>) {
        let answer = match given {
            Some((name, password)) => json!({ "response": "ProvideCredentials",
                                              "username": name, "password": password }),
            None => json!({ "response": "CancelAuth" }),
        };
        self.wire.tell(
            None,
            "Fetch.continueWithAuth",
            json!({ "requestId": request, "authChallengeResponse": answer }),
        );
        let mut known = self.state.known();
        for tab in &mut known.tabs {
            (tab.dialog).take_if(|dialog| dialog.request.as_deref() == Some(request));
        }
    }

    // ── Waiting and checking ───────────────────────────────────────────────

    async fn wait(&self, seconds: Option<f64>, until: Option<&Expected>) -> Result<Done, Stopped> {
        let long = seconds.map(|seconds| Duration::from_secs_f64(seconds.clamp(0.0, MOST_SECONDS)));
        let Some(expected) = until else {
            let (began, long) = (Instant::now(), long.unwrap_or_default());
            // A page that waits for somebody's word does nothing more meanwhile.
            while began.elapsed() < long && !self.state.known().is_held() {
                let left = long.saturating_sub(began.elapsed());
                tokio::time::sleep(left.min(Duration::from_millis(200))).await;
            }
            self.settle().await?;
            return Ok(Done::told("waited"));
        };
        let long = long.unwrap_or_else(|| expected.patience());
        match self.expect(expected, long).await? {
            None => Ok(Done::told("it came")),
            Some(why) => said(format!(
                "it had not come after {:.0} seconds: {why}",
                long.as_secs_f64()
            )),
        }
    }

    /// Whether what is expected of the page comes to hold within `long`: none where it does,
    /// and otherwise what of it does not.
    async fn expect(&self, expected: &Expected, long: Duration) -> Result<Option<String>, Stopped> {
        let began = Instant::now();
        loop {
            // What it waits for may wait for this.
            if self.state.known().is_held() {
                self.settle().await?;
            }
            let why = self.holds(expected).await?;
            if why.is_none() || began.elapsed() >= long {
                return Ok(why);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn holds(&self, expected: &Expected) -> Result<Option<String>, Stopped> {
        let (address, errors, failures, last_error, dialog) = {
            let known = self.state.known();
            let Some(tab) = known.here() else {
                return said("no tab is open");
            };
            (
                tab.address.clone(),
                tab.errors,
                tab.failures,
                tab.log
                    .iter()
                    .rev()
                    .find(|line| line.level == Level::Error && !line.of_a_request)
                    .map(|line| seen::cut(&line.text, 300)),
                tab.dialog.clone(),
            )
        };
        // What is asked of a page is not asked of the one before it, nor of none.
        if self.state.known().here().is_some_and(|tab| tab.coming) {
            return Ok(Some("the page is still to come".to_owned()));
        }
        if let Some(part) = &expected.address
            && !address.contains(part.as_str())
            && !seen::readable(&address).contains(part.as_str())
        {
            let address = self.state.known().told_as(&address);
            return Ok(Some(format!("the page is at {}", seen::cut(&address, 300))));
        }
        if expected.no_errors && errors > 0 {
            return Ok(Some(format!(
                "the page has logged {errors} errors, the last {}",
                quoted(&last_error.unwrap_or_default())
            )));
        }
        if expected.no_failed_requests && failures > 0 {
            return Ok(Some(format!(
                "{failures} of what the page asked for failed; read_network says which"
            )));
        }
        let of_the_page = [
            &expected.text,
            &expected.no_text,
            &expected.element,
            &expected.no_element,
        ];
        if of_the_page.iter().all(|asked| asked.is_none()) {
            return Ok(None);
        }
        if let Some(dialog) = dialog {
            return Ok(Some(format!(
                "the page waits on a box of its own, {}",
                quoted(&dialog.message)
            )));
        }
        let (things, _) = self.things().await?;
        let mut words = Vec::new();
        for thing in &things {
            everything_said(thing, &mut words);
        }
        // Words that stand together may be several texts of the page's, and one text several lines.
        let words = seen::squeezed(&words.join(" "));
        let there = |text: &str| words.contains(&seen::squeezed(&seen::tidy(text)));
        if let Some(text) = expected.text.as_deref().filter(|text| !there(text)) {
            return Ok(Some(format!("the page does not say {}", quoted(text))));
        }
        if let Some(text) = expected.no_text.as_deref().filter(|text| there(text)) {
            return Ok(Some(format!("the page says {}", quoted(text))));
        }
        if let Some(element) = &expected.element
            && !is_there(&things, element)
        {
            return Ok(Some(format!("the page has no {element}")));
        }
        if let Some(element) = &expected.no_element
            && is_there(&things, element)
        {
            return Ok(Some(format!("the page has {element}")));
        }
        Ok(None)
    }

    // ── What is told without being asked for ───────────────────────────────

    /// How often the page steps are done in has turned to another address.
    #[must_use]
    pub fn went(&self) -> (Option<String>, u64) {
        let known = self.state.known();
        (known.here.clone(), known.here().map_or(0, |tab| tab.went))
    }

    /// What happened that whoever asks for steps has not been told: errors the page logged,
    /// requests that failed, a box it put up, tabs and files it opened. Each is told once.
    #[must_use]
    pub fn news(&self) -> Vec<String> {
        let mut known = self.state.known();
        let mut news = std::mem::take(&mut known.news);
        let signed_in = known.as_them().is_some();
        if let Some(tab) = known.here_mut() {
            if let Some(why) = &tab.broke {
                news.push(why.clone());
            }
            if let Some(dialog) = &tab.dialog {
                news.push(format!(
                    "the page waits on a box of its own, {} {}: answer it with answer_dialog",
                    dialog.kind,
                    quoted(&dialog.message)
                ));
            }
            let errors: Vec<String> = tab
                .log
                .iter()
                .skip(tab.log_told)
                .filter(|line| line.level == Level::Error && !line.of_a_request)
                .map(|line| seen::cut(&line.text, 300))
                .collect();
            tab.log_told = tab.log.len();
            if let Some(last) = errors.last() {
                news.push(if errors.len() == 1 {
                    format!("the page logged an error: {last}")
                } else {
                    format!(
                        "the page logged {} errors, the last: {last}; read_console has them",
                        errors.len()
                    )
                });
            }
            let failed: Vec<String> = (tab.asked.iter_mut())
                .filter(|request| !(request.failing_told || request.apart))
                .filter_map(|request| {
                    let why = match &request.outcome {
                        Outcome::Failed(why) if why != "given up by the page" => why.clone(),
                        Outcome::Answered(status, _) if *status >= 400 => status.to_string(),
                        _ => return None,
                    };
                    request.failing_told = true;
                    Some(format!(
                        "{} ({why})",
                        seen::cut(&told_as(&request.address, signed_in), 200)
                    ))
                })
                .collect();
            if !failed.is_empty() {
                let more = failed.len().saturating_sub(3);
                let mut told = format!(
                    "asked for and not had: {}",
                    failed[..failed.len().min(3)].join(", ")
                );
                if more > 0 {
                    told.push_str(&format!(" and {more} more; read_network has them"));
                }
                news.push(told);
            }
        }
        news
    }
}

/// `sessions` in the order each comes after the one it is in, from `top`.
fn in_order(
    top: &str,
    mut sessions: Vec<(String, String, Option<String>)>,
) -> Vec<(String, String, Option<String>)> {
    let mut ordered = Vec::with_capacity(sessions.len());
    let mut from = vec![top.to_owned()];
    ordered.extend(
        sessions
            .iter()
            .position(|(session, ..)| session == top)
            .map(|at| sessions.swap_remove(at)),
    );
    while let Some(parent) = from.pop() {
        let (inside, rest): (Vec<_>, Vec<_>) = sessions
            .into_iter()
            .partition(|(_, _, of)| of.as_deref() == Some(parent.as_str()));
        sessions = rest;
        from.extend(inside.iter().map(|(session, ..)| session.clone()));
        ordered.extend(inside);
    }
    ordered
}

/// The corners of one part of an element, where that has any room.
fn corners(quad: &Value) -> Option<[(f64, f64); 4]> {
    let at = |i: usize| quad.get(i).and_then(Value::as_f64);
    let corners = [
        (at(0)?, at(1)?),
        (at(2)?, at(3)?),
        (at(4)?, at(5)?),
        (at(6)?, at(7)?),
    ];
    around(&corners).is_something().then_some(corners)
}

/// The rectangle around `points`.
fn around(points: &[(f64, f64)]) -> Rect {
    let least = |of: fn(&(f64, f64)) -> f64| points.iter().map(of).fold(f64::MAX, f64::min);
    let most = |of: fn(&(f64, f64)) -> f64| points.iter().map(of).fold(f64::MIN, f64::max);
    Rect {
        left: least(|at| at.0),
        top: least(|at| at.1),
        right: most(|at| at.0),
        bottom: most(|at| at.1),
    }
}

/// Do `work`, which may take long, beside what else is done.
async fn beside<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Stopped> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| Stopped::Said(format!("the page could not be read: {error}")))
}

fn find_thing<'a>(things: &'a [Thing], referred: &Referred) -> Option<&'a Thing> {
    things.iter().find_map(|thing| {
        if thing.element == Some(referred.element) && thing.session == referred.session {
            Some(thing)
        } else {
            find_thing(&thing.inside, referred)
        }
    })
}

fn gone(reference: &str, referred: &Referred) -> String {
    format!(
        "{reference}, {}, is not on the page any more; read it again for what is there now",
        referred.was
    )
}

/// The words a page says anywhere, what its fields hold among them, and none that only screen
/// readers are told.
fn everything_said(thing: &Thing, into: &mut Vec<String>) {
    if thing.role == "text" || !thing.label {
        into.push(thing.name.clone());
    }
    into.extend(thing.value.clone());
    for thing in &thing.inside {
        everything_said(thing, into);
    }
}

/// Whether something of a page is `element`, by its role, its name or both.
fn is_there(things: &[Thing], element: &str) -> bool {
    !reading::called_so(things, element).is_empty()
}

/// `lines`, each with its number, as many as fit in a reading, those that are alike told once with
/// how often: a page may ask for one thing, or say one, hundreds of times. How long one took, after
/// a zero byte, is told of the first. Second, the last that is told of, where not all fit.
fn numbered(lines: &[(u64, String)]) -> (String, Option<u64>) {
    struct Alike<'a> {
        first: u64,
        last: u64,
        times: usize,
        line: &'a str,
        took: Option<&'a str>,
    }
    let mut found: HashMap<&str, usize> = HashMap::new();
    let mut each: Vec<Alike<'_>> = Vec::new();
    let (mut long, mut to) = (0, None);
    for (number, line) in lines {
        let (line, took) = match line.split_once('\0') {
            Some((line, took)) => (line, Some(took)),
            None => (line.as_str(), None),
        };
        if let Some(at) = found.get(line) {
            let alike = &mut each[*at];
            alike.times += 1;
            alike.last = *number;
        } else {
            long += line.len() + 60;
            if long > LONGEST_READING && !each.is_empty() {
                break;
            }
            found.insert(line, each.len());
            each.push(Alike {
                first: *number,
                last: *number,
                times: 1,
                line,
                took,
            });
        }
        to = Some(*number);
    }
    let left = lines
        .iter()
        .filter(|(number, _)| to.is_none_or(|to| *number > to))
        .count();
    let mut told = String::new();
    for Alike {
        first,
        last,
        times,
        line,
        took,
    } in each
    {
        told.push_str(&format!("{first} {line}"));
        if let Some(took) = took {
            told.push_str(&format!(", {took} ms"));
        }
        if times > 1 {
            told.push_str(&format!(" ({times} times, the last {last})"));
        }
        told.push('\n');
    }
    match to.filter(|_| left > 0) {
        Some(to) => {
            told.push_str(&format!(
                "({left} more: read again for them, or `after` {to})\n"
            ));
            (told, Some(to))
        }
        None => (told, None),
    }
}

/// `text`, cut at a line where it is longer than a reading may be, saying so.
fn shortened(text: String) -> String {
    shortened_to(text, LONGEST_READING)
}

fn shortened_to(mut text: String, most: usize) -> String {
    if text.len() <= most {
        return text;
    }
    let mut end = most;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let end = text[..end].rfind('\n').map_or(end, |line| line + 1);
    let left = text[end..].lines().count();
    text.truncate(end);
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!(
        "({left} lines more: read part of it with read_page and a `ref`)\n"
    ));
    text
}

/// Why an address could not be opened, in words.
fn in_words(why: &str, address: &Address) -> String {
    let why = why.trim_start_matches("net::");
    match why {
        "ERR_CONNECTION_REFUSED" if address.leads == Leads::Own => format!(
            "nothing answers at port {}: is your server running, and on that port?",
            address.port
        ),
        "ERR_CONNECTION_REFUSED" | "ERR_CONNECTION_RESET" | "ERR_EMPTY_RESPONSE" => {
            format!("it does not answer ({why})")
        }
        "ERR_TUNNEL_CONNECTION_FAILED" | "ERR_PROXY_CONNECTION_FAILED" => format!(
            "it could not be reached: no such name, nothing there, or an address no page is let \
             go to ({why})"
        ),
        "ERR_CERT_AUTHORITY_INVALID" | "ERR_CERT_COMMON_NAME_INVALID" | "ERR_CERT_DATE_INVALID" => {
            format!("its certificate cannot be trusted ({why})")
        }
        "ERR_ABORTED" => "it was given up".to_owned(),
        "ERR_UNSAFE_PORT" => format!(
            "browsers open no page at port {}, which other services are at; serve it at another",
            address.port
        ),
        _ => why.to_owned(),
    }
}

/// What the keyboard of a system has a browser do in a field, for a chord.
fn command_of(chord: &Chord) -> Option<&'static str> {
    if !(chord.held.ctrl || chord.held.meta) || chord.held.alt {
        return None;
    }
    match chord.key.code.as_str() {
        "KeyA" => Some("selectAll"),
        "KeyC" => Some("copy"),
        "KeyV" => Some("paste"),
        "KeyX" => Some("cut"),
        "KeyZ" if chord.held.shift => Some("redo"),
        "KeyZ" => Some("undo"),
        _ => None,
    }
}

/// What lies over the middle of an element, as a person would say it; nothing where it is what
/// is there.
const WHERE: &str = include_str!("scripts/where.js");

/// Fill in a form's element: `done` where it now is, `press` or `write` where it is to be pressed
/// or written in as a person would, or why it cannot be.
const FILL: &str = include_str!("scripts/fill.js");

/// What a form's element holds.
const HOLDS: &str = include_str!("scripts/holds.js");

/// What an element is, for saying so.
const NAMED: &str = include_str!("scripts/named.js");

/// Where a link leads.
const LEADS: &str = include_str!("scripts/leads.js");
