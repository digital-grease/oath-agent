//! What a browser is held to once its person is signed in there: one site, no script of the
//! agent's, nothing that would hold the sign-in itself, and each change put to somebody first.

use std::time::Duration;

use serde_json::json;

use super::{Again, Browser, Done, Stopped, said};
use crate::keeps::{Keeps, is_of};
use crate::seen;
use crate::sent::Field;
use crate::state::{
    Attached, Held, Hidden, Out, Terms, hear_it_left, hold_lines, let_lines, told_as,
};
use crate::step::{Kept, Recorded, Step};
use crate::wire::Fault;

/// How long what a page sends at one time is waited for, to be asked about together.
/// **Provisional**.
const TOGETHER: Duration = Duration::from_millis(100);

/// How long the browser is waited for to set out for a page. **Provisional**.
const SETS_OUT: Duration = Duration::from_secs(3);

/// How long a page is waited for to say what is filled in on it. **Provisional**.
const TO_SAY: Duration = Duration::from_secs(5);

/// A change a page would send, which waits to be let.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// What it is.
    pub kind: Kind,
    /// The page that would send it, as it is told of.
    pub page: String,
    /// Where to, without what follows the path.
    pub address: String,
    /// What it holds, as far as that can be told, and nothing that looks like a secret.
    pub fields: Vec<Field>,
    /// How large it is, in bytes, where that can be told.
    pub bytes: Option<usize>,
    /// Whether a password or a payment card's number is filled in on the page, or it cannot be
    /// told that none is.
    pub guarded: bool,
}

/// What a change is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A request by this method, which is not one that only reads.
    Request(String),
    /// A line the page would keep open, and could send through with nobody seeing what.
    Line,
}

/// What somebody said of the changes they were asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// These may be sent.
    These,
    /// These, and what its pages send by themselves to the same hosts from here on, but where a
    /// password or a card's number is filled in.
    Every,
    /// None may, and why.
    No(String),
}

/// Each of `held`, as whoever is told of them reads it.
fn named(held: &[Held]) -> String {
    let named = held
        .iter()
        .map(|held| format!("{} {}", held.method, held.place()));
    named.collect::<Vec<_>>().join(", ")
}

impl Browser {
    /// Sign its person in to `site` by what it `keeps` of them, and hold it from here on to what
    /// one they are signed in with is: it goes to that site and to those `with` it, whose own it
    /// may keep too, and nowhere else. It is done before any page is opened.
    ///
    /// # Errors
    ///
    /// Why it could not be.
    pub async fn sign_in(&self, site: &str, with: &[String], keeps: &Keeps) -> Result<(), Fault> {
        self.hold_to(site, with);
        let blank = self.blank().await?;
        keeps.put(&self.wire, &blank).await
    }

    /// Hold it from here on to what one its person is signed in to `site` with is, `with` the
    /// others it may be at.
    pub(super) fn hold_to(&self, site: &str, with: &[String]) {
        let terms = Terms {
            site: Some(site.to_owned()),
            ..Terms::default()
        };
        let sessions: Vec<(String, bool)> = {
            let mut known = self.state.known();
            let mut sites = vec![site.to_owned()];
            sites.extend(with.iter().cloned());
            known.sites = Some(sites);
            known.terms = Some(terms.clone());
            (known.sessions.iter())
                .map(|(session, of)| (session.clone(), !of.works))
                .collect()
        };
        for (session, is_a_page) in sessions {
            hold_lines(&self.wire, &session, &terms, is_a_page);
            if is_a_page {
                hear_it_left(&self.wire, &session);
            }
        }
    }

    /// What the site keeps of its person now, `before` what it kept as they were signed in.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub async fn keeps(&self, before: &Keeps) -> Result<Keeps, Fault> {
        let (sites, addresses) = {
            let known = self.state.known();
            let sites = known.sites.clone().unwrap_or_default();
            let theirs = |address: &&String| {
                let host = crate::window::host_of(address);
                sites.iter().any(|site| is_of(host, site))
            };
            let addresses = known.went_by.iter().filter(theirs).cloned().collect();
            (sites, addresses)
        };
        let blank = self.blank().await?;
        let now = Keeps::read(&self.wire, Some(&blank), &sites, &addresses).await?;
        Ok(before.renewed(now))
    }

    /// What `sites` keep of the person who has it in their hands, and the addresses its pages were
    /// at while they did.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub async fn keeps_of(&self, sites: &[String]) -> Result<Keeps, Fault> {
        let addresses = self
            .went_by()
            .into_iter()
            .filter(|address| {
                let host = crate::window::host_of(address);
                sites.iter().any(|site| is_of(host, site))
            })
            .collect();
        let blank = self.blank().await?;
        Keeps::read(&self.wire, Some(&blank), sites, &addresses).await
    }

    /// The addresses its pages were at while its person had it or was signed in with it.
    #[must_use]
    pub fn went_by(&self) -> std::collections::BTreeSet<String> {
        self.state.known().went_by.clone()
    }

    /// What the browser says of its own sandbox, in the words of its page about it.
    ///
    /// # Errors
    ///
    /// Why it said nothing.
    pub async fn says_of_its_sandbox(&self) -> Result<String, Fault> {
        let blank = self.blank().await?;
        let url = json!({ "url": "chrome://sandbox" });
        self.wire
            .call_within(Some(&blank), "Page.navigate", url, TO_SAY)
            .await?;
        let mut says = String::new();
        for _ in 0..50 {
            let read = json!({ "expression": "document.body.innerText", "returnByValue": true });
            let came = self
                .wire
                .call_within(Some(&blank), "Runtime.evaluate", read, TO_SAY)
                .await?;
            says = came["result"]["value"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .to_owned();
            if says.contains("sandboxed") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(says)
    }

    /// An empty page of the host's own in it, which no list of tabs names.
    async fn blank(&self) -> Result<String, Fault> {
        {
            let mut known = self.state.known();
            if let Some((session, _)) = &known.blank {
                return Ok(session.clone());
            }
            known.hiding = Some(Hidden::Blank);
        }
        let made = self
            .wire
            .call(
                None,
                "Target.createTarget",
                json!({ "url": "about:blank", "background": true }),
            )
            .await;
        if made.is_ok() {
            self.until(TO_SAY, |browser| browser.state.known().blank.is_some())
                .await;
        }
        let mut known = self.state.known();
        if known.hiding == Some(Hidden::Blank) {
            known.hiding = None;
        }
        made?;
        (known.blank.as_ref())
            .map(|(session, _)| session.clone())
            .ok_or_else(|| Fault::Slow("Target.createTarget".to_owned()))
    }

    /// The site its person is signed in to it at, where they are.
    #[must_use]
    pub fn signed_in(&self) -> Option<String> {
        self.state.known().as_them().map(str::to_owned)
    }

    /// Refuse a step that would show or take what a sign-in is.
    pub(super) fn holds_to_its_terms(&self, step: &Step) -> Result<(), Stopped> {
        let Some(site) = self.signed_in() else {
            return Ok(());
        };
        let why = match step {
            Step::JavascriptExec { .. } => "no script of yours runs",
            Step::ReadNetwork { body: Some(_), .. } => {
                "what a request was answered with is not read"
            }
            Step::NewTab {
                person: Some(_), ..
            }
            | Step::Clear {} => "nobody else's tab is opened and nothing is forgotten",
            Step::OpenFile { .. } => "no file of the project is opened",
            Step::LoadExtension { .. } => "no extension is loaded",
            Step::Record {
                what: Recorded::Trace,
            }
            | Step::Save {
                what: Kept::Recorded(Recorded::Trace) | Kept::Heap | Kept::Page | Kept::Response(_),
                ..
            } => "nothing is kept that could hold the sign-in",
            _ => return Ok(()),
        };
        said(format!("{why} where your person is signed in, at {site}"))
    }

    /// Have the page stay where it is that would go to `address`, where its person is signed in:
    /// it was let go to that site and to no other.
    pub(super) fn goes_nowhere_else(&self, address: &str) -> Result<(), Stopped> {
        let Some(site) = self.signed_in() else {
            return Ok(());
        };
        said(format!(
            "it leads to {}, and stayed where it was: where your person is signed in it goes to \
             {site} alone; open the other in a list of its own, where they are not",
            crate::seen::cut(
                &self.state.known().told_as(&crate::seen::tidy(address)),
                300
            )
        ))
    }

    /// The changes held that nobody was asked about yet, what the page sends at one time together.
    pub(super) async fn held_changes(&self) -> Vec<Change> {
        if self.state.known().changing.is_empty() {
            return Vec::new();
        }
        tokio::time::sleep(TOGETHER).await;
        // Nothing of a person's is on a page of the agent's own.
        let own = self.state.known().is_its_own();
        let guarded = !own && self.guarded().await;
        let mut known = self.state.known();
        let mut changes = Vec::new();
        let signed_in = known.as_them().is_some();
        let known = &mut *known;
        for held in &mut known.changing {
            held.asked = true;
            let page = held.page.as_ref().map(|(address, ..)| address.as_str());
            changes.push(Change {
                page: page.map_or_else(String::new, |page| told_as(page, signed_in)),
                kind: match held.request {
                    Some(_) => Kind::Request(held.method.clone()),
                    None => Kind::Line,
                },
                address: held.place(),
                fields: held.fields.clone(),
                bytes: held.bytes,
                guarded,
            });
        }
        known.sends_no_more();
        changes
    }

    /// Whether what no page should be sent unasked is filled in on the page or a frame of it: said
    /// to be, where it cannot be told.
    async fn guarded(&self) -> bool {
        let sessions: Vec<String> = {
            let known = self.state.known();
            let (Some(here), Some(terms)) = (known.here(), &known.terms) else {
                return true;
            };
            // Where steps are done, and wherever what waits comes from.
            let mut tabs = std::collections::BTreeSet::from([here.name.clone()]);
            for held in &known.changing {
                match held.session.as_ref().and_then(|of| known.sessions.get(of)) {
                    Some(of) => tabs.insert(of.tab.clone()),
                    None => return true,
                };
            }
            let left: Vec<&str> = (known.changing.iter())
                .filter(|held| held.leaves)
                .filter_map(|held| held.session.as_deref())
                .chain(
                    known
                        .later
                        .iter()
                        .filter_map(|later| later.session.as_deref()),
                )
                .collect();
            // What is being left answers nothing, and told this as it went.
            let was = tabs.iter().any(|tab| terms.guarded.contains(tab));
            if !left.is_empty() && (was || terms.left_guarded != Some(false)) {
                return true;
            }
            let of_it = |(session, of): (&String, &Attached)| {
                (tabs.contains(&of.tab) && !of.works && !left.contains(&session.as_str()))
                    .then(|| session.clone())
            };
            known.sessions.iter().filter_map(of_it).collect()
        };
        for session in sessions {
            match self.guarded_in(&session).await {
                Ok(false) => {}
                Ok(true) => return true,
                // A frame that went meanwhile holds nothing any more.
                Err(_) if !self.state.known().sessions.contains_key(&session) => {}
                Err(_) => return true,
            }
        }
        false
    }

    /// The same of the frames `session` has, by what the browser itself knows of them: a page hides
    /// nothing from that, though it be in a root of its own that is closed.
    async fn guarded_in(&self, session: &str) -> Result<bool, Stopped> {
        let ask = json!({ "computedStyles": [] });
        let snapshot = self
            .wire
            .call_within(Some(session), "DOMSnapshot.captureSnapshot", ask, TO_SAY)
            .await?;
        Ok(seen::is_guarded(&snapshot))
    }

    /// Look at what is filled in on the page, for what it sends when it cannot be asked: as it is
    /// left, and by itself between steps.
    pub(super) async fn look_at_what_is_filled_in(&self) {
        {
            let known = self.state.known();
            let acted = known
                .here()
                .is_some_and(|tab| known.acted.contains_key(&tab.name));
            if known.as_them().is_none() && !(acted && known.terms.is_some()) {
                return;
            }
        }
        let guarded = self.guarded().await;
        let mut known = self.state.known();
        let here = known.here().map(|tab| tab.name.clone());
        if let (Some(here), Some(terms)) = (here, &mut known.terms) {
            if guarded {
                terms.guarded.insert(here);
            } else {
                terms.guarded.remove(&here);
            }
            terms.left_guarded = None;
        }
    }

    /// Have what the page in `tab` would send be said of, where it is about to be gone for good: once,
    /// whatever it goes on sending. What pages of the agent's own ask for is lost to nobody.
    pub(super) async fn said_of_first(&self, tab: &str) -> Result<(), Stopped> {
        {
            let mut known = self.state.known();
            let would_send = (known.changing.iter())
                .any(|held| held.page.as_ref().is_some_and(|(_, of, _)| of == tab));
            if !would_send || known.is_its_own() || known.closing.as_deref() == Some(tab) {
                return Ok(());
            }
            known.closing = Some(tab.to_owned());
            let page = (known.tabs.iter())
                .find(|of| of.name == tab)
                .map(|of| (of.name.clone(), of.documents));
            known.going.extend(page.map(|page| (page, Out::OnceSaid)));
        }
        let changes = self.held_changes().await;
        if changes.is_empty() {
            return Ok(());
        }
        Err(self.held_for(changes))
    }

    /// Do what is `again` to be done, on the page `on`: what is told to a page is told to that one and
    /// no other, and nobody is told it was done where it was not.
    async fn goes_on_with(&self, again: &Again, on: &(String, u64)) -> Result<Done, Stopped> {
        let is_there = self.state.known().page_here().as_ref() == Some(on);
        let Some(step) = &again.step else {
            return said(format!(
                "that came part way through the step, and how much of it was done is not known: read \
                 the page; {}",
                self.arrived().await
            ));
        };
        if !is_there && (again.rest || step.tells()) {
            return said(format!(
                "the page went elsewhere meanwhile, and {} not done: {}",
                if again.rest {
                    "what was left of the step was"
                } else {
                    "the step was"
                },
                self.arrived().await
            ));
        }
        self.does(step, again.rest).await
    }

    /// Do what was cut short, or not begun, now, where anything was, `before` being what became of
    /// what its page would send.
    async fn the_step_again(&self, before: &str) -> Option<Result<Done, Stopped>> {
        let again = self.again().take()?;
        let done = match &again.on {
            None => match &again.step {
                Some(step) => self.does(step, again.rest).await,
                None => return None,
            },
            Some(on) => match self.settle().await {
                Ok(()) => self.goes_on_with(&again, on).await,
                Err(why) => {
                    if why.waits() {
                        *self.again() = Some(again);
                    }
                    Err(why)
                }
            },
        };
        Some(match done {
            Ok(done) => Ok(Done {
                told: format!("{before}; {}", done.told),
                ..done
            }),
            Err(Stopped::Said(why)) => Err(Stopped::Said(format!("{before}; {why}"))),
            other => other,
        })
    }

    /// Go on with the step whose page would send changes, now that it is known what somebody
    /// `said` of them.
    ///
    /// # Errors
    ///
    /// That they were not sent, and why; or as [`Self::step`].
    pub async fn send_on(&self, said_of_them: Said) -> Result<Done, Stopped> {
        let given_up = super::GivenUp(self);
        let done = self.sent_on(said_of_them).await;
        given_up.unless(&done);
        done
    }

    /// Whoever was asked had the work stopped, which is no answer: nothing that waited is sent, no page
    /// goes on, and each is asked about anew where it is wanted again.
    pub fn is_stopped(&self) {
        let _given_up = super::GivenUp(self);
        *self.again() = None;
        let mut known = self.state.known();
        let held = std::mem::take(&mut known.changing);
        for held in &held {
            held.fail(&self.wire);
        }
        if !held.is_empty() {
            known.news(format!(
                "{}: not sent, since the work was stopped before anybody said whether it may be",
                named(&held)
            ));
        }
        known.given_up.clear();
    }

    async fn sent_on(&self, said_of_them: Said) -> Result<Done, Stopped> {
        let (asked, given_up) = {
            let mut known = self.state.known();
            let (asked, later): (Vec<Held>, Vec<Held>) = std::mem::take(&mut known.changing)
                .into_iter()
                .partition(|held| held.asked);
            known.changing = later;
            // Its page is not left before what is let is on its way.
            known.sending = !asked.is_empty();
            if let (Said::Every, Some(terms)) = (&said_of_them, &mut known.terms) {
                terms.changes.extend(asked.iter().filter_map(Held::host));
                terms.changes.sort();
                terms.changes.dedup();
            }
            (asked, std::mem::take(&mut known.given_up))
        };
        if let Said::No(why) = said_of_them {
            if asked.is_empty() {
                return self.over(said(why));
            }
            for held in &asked {
                held.fail(&self.wire);
            }
            self.state.known().was_refused(&asked);
            let not_sent = format!("{}: not sent: {why}", named(&asked));
            let (goes, went_on) = self.goes_now(true);
            if let Some(done) = self.the_step_again(&not_sent).await {
                return self.over(done);
            }
            // What it sent aside, a step that was to go elsewhere does, or did.
            let done = if self.sets_out().await || goes {
                match self.settle().await {
                    Ok(()) => Ok(Done::read(format!("{not_sent}; {}", self.arrived().await))),
                    Err(Stopped::Said(why)) => Err(Stopped::Said(format!("{not_sent}; {why}"))),
                    Err(other) => Err(other),
                }
            } else if went_on {
                Ok(Done::read(format!("{not_sent}; {}", self.arrived().await)))
            } else {
                said(not_sent)
            };
            return self.over(done);
        }
        if asked.is_empty() && !given_up.is_empty() {
            return self.over(said(format!(
                "{}: the page gave up waiting before it was answered, so it was not sent; do the \
                 step again if it is still wanted",
                given_up.join(", ")
            )));
        }
        let lost = self.lets(&asked).await;
        let sent: Vec<Held> = (asked.iter())
            .filter(|held| !lost.contains(held))
            .cloned()
            .collect();
        let mut what = format!("{}: sent", named(&sent));
        if !lost.is_empty() {
            what = format!(
                "{what}; {}: not sent, its page having gone elsewhere first",
                named(&lost)
            );
        }
        // The page that asked for a line was refused it as it asked: the next to come up has it.
        let to: Vec<String> = asked
            .iter()
            .filter(|held| held.request.is_none())
            .filter_map(|held| crate::state::host_of(&held.address))
            .collect();
        let lines = !to.is_empty();
        if lines {
            let sessions: Vec<String> = {
                let mut known = self.state.known();
                if let Some(terms) = &mut known.terms {
                    terms.lines.extend(to.iter().cloned());
                }
                known.sessions.keys().cloned().collect()
            };
            for (session, host) in sessions
                .iter()
                .flat_map(|session| to.iter().map(move |host| (session, host)))
            {
                let_lines(&self.wire, session, host);
            }
        }
        self.goes_now(false);
        if let Some(done) = self.the_step_again(&what).await {
            return self.over(done);
        }
        self.sets_out().await;
        let settled = self.settle().await;
        let done = match settled {
            Ok(()) => Ok(Done::read(format!(
                "{what}; {}{}",
                self.arrived().await,
                if lines {
                    "\nthe page may keep a line open once it is opened again: navigate to \
                     `reload`"
                } else {
                    ""
                }
            ))),
            Err(why) => Err(why),
        };
        self.over(done)
    }

    /// Let `asked` be sent, what their page is left by last: all else is on its way by then, or would
    /// be given up with it. Gives those that were not, their page having turned elsewhere meanwhile.
    async fn lets(&self, asked: &[Held]) -> Vec<Held> {
        let (last, first): (Vec<&Held>, Vec<&Held>) = asked.iter().partition(|held| held.whole);
        for held in &first {
            held.go(&self.wire);
        }
        let waits = {
            let mut known = self.state.known();
            // Held as they were until then: whoever stops waiting meanwhile leaves none unsaid of.
            known
                .changing
                .extend(last.iter().map(|held| (*held).clone()));
            !last.is_empty() || known.leaves_once_said()
        };
        if waits {
            let sent: Vec<String> = (first.iter())
                .filter_map(|held| held.network.clone())
                .collect();
            self.until(super::THE_REST, |browser| {
                browser.state.known().have_come(&sent)
            })
            .await;
        }
        let mut known = self.state.known();
        let (goes, later): (Vec<Held>, Vec<Held>) = std::mem::take(&mut known.changing)
            .into_iter()
            .partition(|held| held.whole && held.asked);
        known.changing = later;
        for held in &goes {
            held.go(&self.wire);
            let way = Out::Asked(held.network.clone());
            known.is_going(held.session.as_deref(), way);
        }
        (last.into_iter())
            .filter(|held| !goes.contains(held))
            .cloned()
            .collect()
    }

    /// Where the step being done is one to leave its page, wait for the browser to have set out: an
    /// answer may be quicker. Whether it is one.
    async fn sets_out(&self) -> bool {
        let Some(page) = self.state.known().departs.clone() else {
            return false;
        };
        self.until(SETS_OUT, |browser| {
            let known = browser.state.known();
            known.page_here().as_ref() != Some(&page)
                || known.leaving.is_some()
                || known.here().is_none_or(|tab| tab.coming)
        })
        .await;
        true
    }

    /// Have each page go that waited for what it would send to be said of; whether the one steps are
    /// done on does, and whether one did before in this step though somebody said no. After a
    /// second no it stays where it is.
    fn goes_now(&self, no: bool) -> (bool, bool) {
        let mut known = self.state.known();
        known.sending = false;
        let here = known.here.clone();
        let was = known.went_on;
        if no && was {
            known.gives_up_going(&self.wire, |page| Some(&page.0) == here.as_ref());
        }
        let goes = (known.later.iter()).any(|later| here.as_ref() == Some(&later.page.0));
        known.went_on |= no && goes;
        known.go_after(&self.wire);
        (goes, was)
    }

    /// Go on with the step whose page would ask others than the agent's own servers, now that it is
    /// known whether it `may`: what it asked them for is asked, and is from here on, or is not,
    /// and is not again.
    ///
    /// # Errors
    ///
    /// As [`Self::step`].
    pub async fn reach(&self, may: Result<(), String>) -> Result<Done, Stopped> {
        let given_up = super::GivenUp(self);
        let done = self.reached(may).await;
        given_up.unless(&done);
        done
    }

    async fn reached(&self, may: Result<(), String>) -> Result<Done, Stopped> {
        let mut hosts: Vec<String> = Vec::new();
        let mut stayed = None;
        let asked = {
            let mut known = self.state.known();
            let (asked, later): (Vec<Held>, Vec<Held>) = std::mem::take(&mut known.changing)
                .into_iter()
                .partition(|held| held.asked);
            known.changing = later;
            known.sending = !asked.is_empty();
            known.given_up.clear();
            for held in &asked {
                let Some(host) = crate::state::host_of(&held.address) else {
                    continue;
                };
                match &may {
                    Ok(()) => {
                        known.reaches.insert(host.clone());
                    }
                    Err(why) => {
                        known.refused.insert(host.clone(), why.clone());
                        if held.whole {
                            stayed = Some(format!(
                                "it leads to {}, and stayed where it was: {why}",
                                held.place()
                            ));
                        }
                    }
                }
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
            if let (Err(why), false, None) = (&may, hosts.is_empty(), &stayed) {
                let what = hosts.join(", ");
                known.news(format!(
                    "the page asked {what} for something and was not let, which is a rule and no \
                     fault of the network: {why}"
                ));
            }
            asked
        };
        if may.is_ok() {
            self.lets(&asked).await;
        } else {
            for held in &asked {
                held.fail(&self.wire);
            }
        }
        self.goes_now(false);
        if let Some(why) = stayed {
            return self.over(said(why));
        }
        if let Some(done) = self.the_step_again("it went on").await {
            return self.over(done);
        }
        self.sets_out().await;
        let done = match self.settle().await {
            Ok(()) => Ok(Done::read(self.arrived().await)),
            Err(why) => Err(why),
        };
        self.over(done)
    }

    /// Have its own pages ask about whomever they were let ask before.
    pub fn reaches_nobody(&self) {
        self.state.known().reaches.clear();
    }

    /// Take `host`'s own certificate from here on, which nobody else vouches for: whoever says so
    /// has seen to it that nobody else is reached by that name.
    pub fn trust(&self, host: &str) {
        let mut known = self.state.known();
        known.untrusted = None;
        known.trusted.insert(host.to_owned());
    }
}
