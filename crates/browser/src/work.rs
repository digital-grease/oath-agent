//! A browser, worked one step after another.
//!
//! Each step is done as a person's hand would do it: an element is brought into view and
//! pressed at a place where it is what would be pressed, keys go to what has the page's cursor,
//! and what follows is waited for as long as the page is still at it. A step that cannot be done
//! says why in words its asker can act on, and what is not done is not said to be.

mod making;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};

use crate::address::{Address, Leads};
use crate::keys::{self, Chord, Held};
use crate::reading::{self, Asked, Meaning, Referred};
use crate::seen::{self, Layout, Rect, Thing};
use crate::state::{Level, Outcome, Project, State, VIEW, stop};
use crate::step::{Expected, Filter, Given, MOST_SECONDS, Step, Target, Way};
use crate::wire::{Fault, Wire};

/// How long a page is waited for once a step has set it going. **Provisional**: what takes
/// longer is waited for by a step of its own.
const LOADING: Duration = Duration::from_secs(15);

/// How long the rest of a page is waited for once its own document is there: frames, and what
/// it goes on asking for. **Provisional**.
const THE_REST: Duration = Duration::from_secs(4);

/// How long a page must have been still to be taken for done.
const STILL: Duration = Duration::from_millis(150);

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
    meaning: Option<Arc<dyn Meaning>>,
}

/// Where in the view a step is done.
struct Spot {
    x: f64,
    y: f64,
    /// What is there, for saying so.
    what: String,
}

impl Browser {
    /// Work the browser at the other end of this pipe, whose tabs are called `tabs`-1 and on, and
    /// whose pages go only to `sites` and those they are let go to, where it is held to any, and
    /// which puts what pages give it in the folder `downloads`. Where the pages are the agent's
    /// own, `project` gives them its files.
    ///
    /// # Errors
    ///
    /// Why it could not be: it ended as it started, for one.
    pub async fn open(
        from: impl tokio::io::AsyncRead + Send + Unpin + 'static,
        to: impl tokio::io::AsyncWrite + Send + Unpin + 'static,
        tabs: &'static str,
        sites: Option<Vec<String>>,
        downloads: &str,
        project: Option<Arc<dyn Project>>,
    ) -> Result<Self, Fault> {
        let state = Arc::new(State::new(tabs, sites.is_some()));
        state.known().project = project;
        if let Some(sites) = sites {
            state.known().sites = Some(sites);
        }
        let heard = Arc::clone(&state);
        let wire = Wire::open(from, to, move |wire, event| heard.hear(wire, &event));
        let browser = Self {
            wire,
            state,
            worlds: Mutex::default(),
            pointer: Mutex::new((0.0, 0.0)),
            meaning: None,
        };
        let started = Duration::from_secs(60);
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
        let _ = self
            .wire
            .call_within(None, "Browser.close", json!({}), Duration::from_secs(5))
            .await;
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

    /// Where the page steps are done on is.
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
        self.state.known().working = true;
        let done = self.do_step(step).await;
        self.over(done)
    }

    /// Go on with the step that leads elsewhere, now that it is known whether its page `may`: it
    /// goes there, or stays where it was.
    ///
    /// # Errors
    ///
    /// That it stayed, and why; or as [`Self::step`].
    pub async fn go_on(&self, may: Result<(), String>) -> Result<Done, Stopped> {
        let leaving = self.state.known().leaving.take();
        let Some(leaving) = leaving else {
            return Ok(Done::read(self.arrived().await));
        };
        if let Err(why) = may {
            stop(&self.wire, Some(&leaving.session), &leaving.request);
            self.state.known().working = false;
            return said(format!(
                "it leads to {}, and stayed where it was: {why}",
                seen::cut(&seen::tidy(&leaving.address), 300)
            ));
        }
        if let Ok(address) = crate::address::read(&leaving.address) {
            self.allow(&address.host);
        }
        self.wire.tell(
            Some(&leaving.session),
            "Fetch.continueRequest",
            json!({ "requestId": leaving.request }),
        );
        let settled = self.settle().await;
        let done = match settled {
            Ok(()) => Ok(Done::read(self.arrived().await)),
            Err(why) => Err(why),
        };
        self.over(done)
    }

    /// A step is over, but for one whose page is held until somebody says where it may go.
    fn over(&self, done: Result<Done, Stopped>) -> Result<Done, Stopped> {
        let left = {
            let mut known = self.state.known();
            if matches!(done, Err(Stopped::Leads(_))) {
                return done;
            }
            known.working = false;
            known.leaving.take()
        };
        // What it set going that is still held was asked about by nobody.
        if let Some(leaving) = left {
            stop(&self.wire, Some(&leaving.session), &leaving.request);
        }
        done
    }

    async fn do_step(&self, step: &Step) -> Result<Done, Stopped> {
        self.stands_in_the_way(step)?;
        self.come_to_the_front().await;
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
            Step::NewTab { url } => self.new_tab(url.as_deref()).await,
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
            Step::Screenshot { whole } => self.screenshot(*whole).await,
            Step::Zoom { region } => self.zoom(*region).await,
            Step::ReadConsole {} => Ok(Done::read(self.read_console()?)),
            Step::ReadNetwork { body } => self.read_network(*body).await,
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
                let referred = self.referred(reference)?;
                self.bring_into_view(&referred).await?;
                self.settle().await?;
                Ok(Done::told(format!("{} is in view", referred.was)))
            }
            Step::Type { text } => self.type_text(text).await,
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
        if let (Some(dialog), false) = (&tab.dialog, matches!(step, Step::AnswerDialog { .. })) {
            return said(format!(
                "the page waits on a box of its own, {} {:?}; answer it with answer_dialog",
                dialog.kind, dialog.message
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
        Ok(self.wire.call(Some(session), method, params).await?)
    }

    /// Call what a page may answer with a box of its own, which holds the call: that is then
    /// what came of it.
    async fn act(&self, session: &str, method: &str, params: Value) -> Result<(), Stopped> {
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
                    if known.leaving.is_some()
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
            let leads = self
                .state
                .known()
                .leaving
                .as_ref()
                .map(|leaving| leaving.address.clone());
            if let Some(leads) = leads {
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
                return Ok(());
            }
            if loading || waiting {
                still = None;
            } else if still.get_or_insert_with(Instant::now).elapsed() >= STILL {
                self.agree().await;
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    // ── Going ──────────────────────────────────────────────────────────────

    async fn navigate(&self, url: &str) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        match url.trim() {
            "reload" => {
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
                        known.leaving.is_some()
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
        if let Some(address) = info["url"].as_str()
            && !address.is_empty()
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
        let address = seen::cut(&tab.address, 500);
        // One with no title is called by its address.
        if tab.title.is_empty() || address.ends_with(tab.title.as_str()) {
            format!("at {address}")
        } else {
            format!("at {address}, {:?}", seen::cut(&tab.title, 200))
        }
    }

    async fn new_tab(&self, url: Option<&str>) -> Result<Done, Stopped> {
        let address = url
            .map(crate::address::read)
            .transpose()
            .map_err(Stopped::Said)?;
        if self.state.known().tabs.len() >= crate::state::MOST_TABS {
            return said("as many tabs are open as there may be; close one");
        }
        let made = self
            .wire
            .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await?;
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
                    "{}{} {} {:?}",
                    if known.here.as_deref() == Some(&tab.name) {
                        "* "
                    } else {
                        "  "
                    },
                    tab.name,
                    seen::cut(&tab.address, 200),
                    seen::cut(&tab.title, 100),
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
                .filter(|(_, of)| of.tab == tab.name)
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
        let layout = Layout::read(&snapshot, window);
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
                    let of_it = seen::things(session, id, &read, &layout);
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
        seen::put_in_the_untold(&mut things, session, frame, &layout);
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
                let referred = self.referred(reference)?;
                match find_thing(&things, &referred) {
                    Some(thing) => Some(vec![thing.clone()]),
                    None => return said(gone(reference, &referred)),
                }
            }
        };
        Ok(Done::read(self.tell(
            within.as_deref().unwrap_or(&things),
            &address,
            filter,
            depth.max(1),
        )))
    }

    fn tell(&self, things: &[Thing], address: &str, filter: Filter, depth: u32) -> String {
        let mut known = self.state.known();
        let Some(tab) = known.here_mut() else {
            return "no tab is open".to_owned();
        };
        let asked = Asked {
            filter,
            depth,
            address,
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

    /// What can be acted on in view, for whoever has not asked for it: a page that has just come
    /// up. At most `most` bytes of it.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub async fn glance(&self, most: usize) -> Result<String, Stopped> {
        let (things, address) = self.things().await?;
        let told = self.tell(&things, &address, Filter::Interactive, reading::DEPTH);
        Ok(shortened_to(told, most))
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
                "nothing on the page is like {query:?}; read_page tells what there is"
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

    async fn screenshot(&self, whole: bool) -> Result<Done, Stopped> {
        let (session, address) = self.here()?;
        let mut params = json!({ "format": "png" });
        if whole {
            let metrics = self
                .call(&session, "Page.getLayoutMetrics", json!({}))
                .await?;
            let size = |name: &str| {
                metrics["cssContentSize"][name]
                    .as_f64()
                    .unwrap_or(f64::from(self.view().1))
            };
            params["captureBeyondViewport"] = true.into();
            params["clip"] = json!({ "x": 0, "y": 0, "width": size("width"),
                                     "height": size("height").min(TALLEST), "scale": 1 });
        }
        self.picture(
            &session,
            params,
            format!(
                "{} {}",
                if whole { "the page at" } else { "the view of" },
                seen::cut(&address, 300)
            ),
        )
        .await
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
                              "scale": scale } }),
            format!("part of {}", seen::cut(&address, 300)),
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

    fn read_console(&self) -> Result<String, Stopped> {
        let mut known = self.state.known();
        let Some(tab) = known.here_mut() else {
            return said("no tab is open");
        };
        let mut told = String::new();
        for line in tab.log.iter().skip(tab.log_read) {
            told.push_str(match line.level {
                Level::Error => "error: ",
                Level::Warning => "warning: ",
                Level::Note => "log: ",
            });
            told.push_str(&line.text);
            if let Some(from) = &line.from {
                told.push_str(&format!(" ({from})"));
            }
            told.push('\n');
        }
        tab.log_read = tab.log.len();
        Ok(if told.is_empty() {
            "the page has logged nothing since this was last read".to_owned()
        } else {
            shortened(told)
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

    async fn read_network(&self, body: Option<u64>) -> Result<Done, Stopped> {
        if let Some(number) = body {
            let (id, session, address) = self.answered(number)?;
            let answered = self
                .call(
                    &session,
                    "Network.getResponseBody",
                    json!({ "requestId": id }),
                )
                .await
                .map_err(|_| {
                    Stopped::Said(format!(
                        "what {address} was answered with is not kept: it has not come, or its \
                         page is gone"
                    ))
                })?;
            let text = answered["body"].as_str().unwrap_or_default();
            if answered["base64Encoded"].as_bool() == Some(true) {
                return Ok(Done::told(format!(
                    "{address} was answered with {} bytes that are no text; save keeps them, as \
                     request-{number}",
                    text.len() / 4 * 3
                )));
            }
            return Ok(Done::read(shortened(
                oath_core::text::reveal_keeping_lines(text).into_owned(),
            )));
        }
        let mut known = self.state.known();
        let Some(tab) = known.here_mut() else {
            return said("no tab is open");
        };
        let mut told = String::new();
        for request in &tab.asked {
            // One still waited for was told of, and is again once something came of it.
            if request.number <= tab.asked_read {
                continue;
            }
            told.push_str(&format!(
                "{} {} {} {}: {}{}\n",
                request.number,
                request.method,
                seen::cut(&request.address, 300),
                request.kind,
                match &request.outcome {
                    Outcome::Waiting => "no answer yet".to_owned(),
                    Outcome::Answered(status, kind) => format!("{status} {kind}"),
                    Outcome::Failed(why) => format!("failed, {why}"),
                },
                request
                    .took
                    .map(|took| format!(", {took} ms"))
                    .unwrap_or_default(),
            ));
        }
        tab.asked_read = tab
            .asked
            .back()
            .map_or(tab.asked_read, |request| request.number);
        Ok(Done::read(if told.is_empty() {
            "the page has asked for nothing since this was last read".to_owned()
        } else {
            shortened(told)
        }))
    }

    // ── Acting ─────────────────────────────────────────────────────────────

    fn referred(&self, reference: &str) -> Result<Referred, Stopped> {
        let known = self.state.known();
        let tab = known.here();
        match tab.and_then(|tab| tab.references.referred(reference)) {
            Some(referred) => Ok(referred.clone()),
            None if tab.is_some_and(|tab| tab.references.was_given(reference)) => said(format!(
                "{reference} is of a page that is gone; read the page again for what is there now"
            )),
            None => said(format!(
                "{reference} is no reference of this tab's; read_page and find give them"
            )),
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
                .call(
                    &at.0,
                    "Runtime.callFunctionOn",
                    json!({ "functionDeclaration": function, "objectId": object,
                            "arguments": arguments, "returnByValue": by_value,
                            "awaitPromise": true, "userGesture": true }),
                )
                .await?;
            if let Some(details) = answered.get("exceptionDetails") {
                tracing::debug!(%details, "a script of the host's own failed in a page");
                return said(format!("{} could not be worked", referred.was));
            }
            return Ok(answered["result"].clone());
        }
        said(format!("{} could not be worked", referred.was))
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

    /// Where in the view `session`'s page has its top left corner.
    async fn corner(&self, session: &str) -> Result<(f64, f64), Stopped> {
        let (mut x, mut y) = (0.0, 0.0);
        let mut of = session.to_owned();
        loop {
            let (frame, parent) = {
                let known = self.state.known();
                match known.sessions.get(&of) {
                    Some(attached) => (attached.frame.clone(), attached.parent.clone()),
                    None => return said("what it is in is gone"),
                }
            };
            let Some(parent) = parent else {
                return Ok((x, y));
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
            let at = |i: usize| boxes["model"]["content"][i].as_f64().unwrap_or(0.0);
            x += at(0);
            y += at(1);
            of = parent;
        }
    }

    /// Where `target` is in the view, brought into it, and nothing lying over it where it is to
    /// be `pressed`.
    async fn spot(&self, target: &Target, pressed: bool) -> Result<Spot, Stopped> {
        let reference = match target {
            Target::Place { x, y } => {
                let view = self.view();
                if !(0.0..f64::from(view.0)).contains(x) || !(0.0..f64::from(view.1)).contains(y) {
                    return said(format!(
                        "{x}, {y} is outside the view, which is {} by {}",
                        view.0, view.1
                    ));
                }
                return Ok(Spot {
                    x: *x,
                    y: *y,
                    what: format!("{x}, {y}"),
                });
            }
            Target::Element { reference } => reference,
        };
        let referred = self.referred(reference)?;
        self.bring_into_view(&referred).await?;
        // Where its page has it, and what lies over it there.
        let found = self.on(&referred, WHERE, &[]).await?;
        if let (true, Some(over)) = (pressed, found["over"].as_str()) {
            return said(format!(
                "{} is under {}, which would be pressed in its place; close or move that first",
                referred.was,
                seen::cut(&seen::tidy(over), 200)
            ));
        }
        let quads = self
            .call(
                &referred.session,
                "DOM.getContentQuads",
                json!({ "backendNodeId": referred.element }),
            )
            .await?;
        let (left, top) = self.corner(&referred.session).await?;
        let middle = quads["quads"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(middle)
            .next();
        let Some((x, y)) = middle else {
            return said(format!("{} takes no room on the page", referred.was));
        };
        Ok(Spot {
            x: x + left,
            y: y + top,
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
        known.leaving.is_some() || known.here().is_none_or(|tab| tab.dialog.is_some())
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

    async fn type_text(&self, text: &str) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        // Key by key where a person would, so that a page that answers each does; what is long
        // goes in at once, as if it were pasted.
        let by_keys = text.chars().count() <= 500;
        let mut written = String::new();
        if by_keys {
            for sign in text.chars() {
                match keys::typing(sign) {
                    Some((key, shift)) if by_keys => {
                        if !written.is_empty() {
                            self.insert(&session, &std::mem::take(&mut written)).await?;
                        }
                        let held = Held {
                            shift,
                            ..Held::default()
                        };
                        let chord = Chord { held, key };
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
            self.insert(&session, &written).await?;
        }
        self.settle().await?;
        Ok(Done::told(format!(
            "typed {} characters",
            text.chars().count()
        )))
    }

    async fn insert(&self, session: &str, text: &str) -> Result<(), Stopped> {
        self.act(session, "Input.insertText", json!({ "text": text }))
            .await
    }

    async fn form_input(&self, reference: &str, value: &Given) -> Result<Done, Stopped> {
        let referred = self.referred(reference)?;
        self.bring_into_view(&referred).await?;
        let given = match value {
            Given::Ticked(ticked) => json!(ticked),
            Given::Number(number) => json!(number.to_string()),
            Given::Words(words) => json!(words),
        };
        let came = self.on(&referred, FILL, &[given]).await?;
        match came["how"].as_str() {
            Some("done") => {}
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
        let holds = self.on(&referred, HOLDS, &[]).await.ok();
        Ok(Done::read(match holds.as_ref().and_then(Value::as_str) {
            Some(holds) => format!("{} now holds {:?}", referred.was, seen::cut(holds, 200)),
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
        let mut params = json!({ "accept": accept });
        if let Some(text) = text {
            params["promptText"] = text.into();
        }
        self.call(&dialog.session, "Page.handleJavaScriptDialog", params)
            .await?;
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

    // ── Waiting and checking ───────────────────────────────────────────────

    async fn wait(&self, seconds: Option<f64>, until: Option<&Expected>) -> Result<Done, Stopped> {
        let long = seconds.map(|seconds| Duration::from_secs_f64(seconds.clamp(0.0, MOST_SECONDS)));
        let Some(expected) = until else {
            tokio::time::sleep(long.unwrap_or_default()).await;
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
        if let Some(part) = &expected.address
            && !address.contains(part.as_str())
        {
            return Ok(Some(format!("the page is at {}", seen::cut(&address, 300))));
        }
        if expected.no_errors && errors > 0 {
            return Ok(Some(format!(
                "the page has logged {errors} errors, the last {:?}",
                last_error.unwrap_or_default()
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
                "the page waits on a box of its own, {:?}",
                dialog.message
            )));
        }
        let (things, _) = self.things().await?;
        let mut words = Vec::new();
        for thing in &things {
            everything_said(thing, &mut words);
        }
        let words = squeezed(&words.join(" "));
        let there = |text: &str| words.contains(&squeezed(text));
        if let Some(text) = expected.text.as_deref().filter(|text| !there(text)) {
            return Ok(Some(format!("the page does not say {text:?}")));
        }
        if let Some(text) = expected.no_text.as_deref().filter(|text| there(text)) {
            return Ok(Some(format!("the page says {text:?}")));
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
        if let Some(tab) = known.here_mut() {
            if let Some(why) = &tab.broke {
                news.push(why.clone());
            }
            if let Some(dialog) = &tab.dialog {
                news.push(format!(
                    "the page waits on a box of its own, {} {:?}: answer it with answer_dialog",
                    dialog.kind, dialog.message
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
            let failed: Vec<String> = tab
                .asked
                .iter()
                .filter(|request| request.number > tab.failures_told)
                .filter_map(|request| match &request.outcome {
                    Outcome::Failed(why) if why != "given up by the page" => {
                        Some(format!("{} ({why})", seen::cut(&request.address, 200)))
                    }
                    Outcome::Answered(status, _) if *status >= 400 => {
                        Some(format!("{} ({status})", seen::cut(&request.address, 200)))
                    }
                    _ => None,
                })
                .collect();
            tab.failures_told = tab
                .asked
                .iter()
                .rev()
                .find(|request| request.outcome != Outcome::Waiting)
                .map_or(tab.failures_told, |request| {
                    request.number.max(tab.failures_told)
                });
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

/// The middle of one part of an element, where that has any room.
fn middle(quad: &Value) -> Option<(f64, f64)> {
    let at = |i: usize| quad.get(i).and_then(Value::as_f64);
    let xs = [at(0)?, at(2)?, at(4)?, at(6)?];
    let ys = [at(1)?, at(3)?, at(5)?, at(7)?];
    let span = |of: &[f64; 4]| {
        of.iter().copied().fold(f64::MIN, f64::max) - of.iter().copied().fold(f64::MAX, f64::min)
    };
    (span(&xs) >= 1.0 && span(&ys) >= 1.0)
        .then(|| (xs.iter().sum::<f64>() / 4.0, ys.iter().sum::<f64>() / 4.0))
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

fn squeezed(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Whether something of a page is `element`: by its role and its words between quotes where it
/// is written so, and by a good likeness where it is not.
fn is_there(things: &[Thing], element: &str) -> bool {
    let quoted = element
        .split_once('"')
        .and_then(|(role, rest)| Some((role.trim(), rest.rsplit_once('"')?.0)));
    match quoted {
        Some((role, name)) => {
            let name = squeezed(name);
            any(things, &|thing| {
                (role.is_empty() || thing.role == role.to_lowercase())
                    && thing.role != "text"
                    && squeezed(&thing.name).contains(&name)
            })
        }
        None => reading::like(things, element, 1)
            .first()
            .is_some_and(|(how_well, _)| *how_well >= 0.8),
    }
}

fn any(things: &[Thing], is: &impl Fn(&Thing) -> bool) -> bool {
    things
        .iter()
        .any(|thing| is(thing) || any(&thing.inside, is))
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
        "({left} lines more: read part of it by a `ref`, or by a filter)\n"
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
