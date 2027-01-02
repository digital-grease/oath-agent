//! What is known of a browser as it goes: its tabs, what each has logged and asked for, and what
//! stands in the way.
//!
//! Fed by what the browser says as it says it ([`State::hear`]), where nothing may wait: a tab is
//! made ready the moment it opens, before anything of it has run, by answers sent back from
//! there. Everything a page can make more of is kept to a bound, the oldest let go of first.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::watch;

use crate::reading::References;
use crate::seen::{cut, tidy};
use crate::sent::Field;
use crate::step::{Answer, Prepared};
use crate::wire::{Event, Wire};

/// The most lines of a page's log, and of what it asked for, kept for one tab.
/// **Provisional**.
const KEPT: usize = 500;

/// How long after a page was left what it sent just before may still be heard of. **Provisional**: a
/// loaded machine was some hundreds of milliseconds late.
const LATE: Duration = Duration::from_secs(10);

/// The longest of one line of a log kept.
const LONGEST_LINE: usize = 2_000;

/// The most tabs open at once. **Provisional**: past it one a page opens is closed again.
pub const MOST_TABS: usize = 20;

/// The most hosts noted between two times they are asked for. **Provisional**.
const MOST_HOSTS: usize = 2_000;

/// The view every page is drawn in, in pixels.
pub const VIEW: (u32, u32) = (1280, 800);

/// Whose pages a browser opens, by which it is held to where they may go and what they may send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// The agent's own, on the loopback its commands share: they go nowhere else but where
    /// somebody let them.
    Own,
    /// Sites of the web, where nobody is signed in.
    Web,
    /// Machines of its person's own network, apart from the web, so that no page of that reaches
    /// one: what they load of it is theirs, and no page of it is opened beside them.
    Near,
    /// One site, where its person is.
    Theirs,
}

impl Whose {
    /// What its tabs are called, before their numbers.
    #[must_use]
    pub const fn tabs(self) -> &'static str {
        match self {
            Self::Own => "tab",
            Self::Web => "web",
            Self::Near => "net",
            Self::Theirs => "signed",
        }
    }
}

/// A box of the browser's own a page has put up, which holds everything until it is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dialog {
    /// `alert`, `confirm`, `prompt`, `beforeunload`, or `password` where a server asks for a name
    /// and a password.
    pub kind: String,
    /// What it says.
    pub message: String,
    /// The session it is answered in.
    pub session: String,
    /// The request a name and a password are asked for.
    pub request: Option<String>,
    /// The host that asks for a name and a password, where one does: its page is not there yet.
    pub asker: Option<String>,
}

/// How bad a line of a log is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// An error, one nothing caught among them.
    Error,
    /// A warning.
    Warning,
    /// Anything else.
    Note,
}

/// One line a page logged, or the browser did of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// How bad.
    pub level: Level,
    /// What it says.
    pub text: String,
    /// Where in the page's own files it came from, if it says.
    pub from: Option<String>,
    /// Whether it says only that something asked for was not had, which is told of the asking.
    pub of_a_request: bool,
}

/// What became of something a page asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing yet.
    Waiting,
    /// It was answered, by this number, with this kind of thing.
    Answered(u16, String),
    /// It was not: why.
    Failed(String),
}

/// One thing a page asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// Its number here, for asking what it was answered with.
    pub number: u64,
    /// The browser's own name for it, and the session it is asked in.
    pub(crate) id: (String, String),
    /// Its name for the document that asks.
    of: String,
    /// The address of the page that made the worker whose script it is.
    made_by: Option<String>,
    /// `GET`, `POST`.
    pub method: String,
    /// The address, whole.
    pub address: String,
    /// What for: `document`, `script`, `fetch`.
    pub kind: String,
    /// What became of it.
    pub outcome: Outcome,
    began: Instant,
    /// How long it took, in milliseconds.
    pub took: Option<u64>,
    /// The headers it was asked with, and those it was answered with.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) answered: Vec<(String, String)>,
    /// Whether it stays open for as long as its page does.
    lasts: bool,
    /// Whether the browser asks for it by itself, and no page misses it: its own small picture.
    pub(crate) apart: bool,
    /// How much of it was told: nothing, that it waits, or what became of it.
    pub(crate) told: Option<bool>,
    /// Whether its failing was told of unasked.
    pub(crate) failing_told: bool,
}

/// A file a page gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    /// The browser's name for it, which is the file's in its folder.
    pub id: String,
    /// The name the page gives it.
    pub name: String,
    /// Where it came from.
    pub address: String,
    /// Whether it is whole; none while it comes.
    pub whole: Option<bool>,
    /// How many bytes of it are here.
    pub bytes: u64,
}

/// Why a file of an agent's project is not given to a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoFile {
    /// There is none there.
    None,
    /// There is, and it is not for a page to have: why.
    Kept(String),
}

/// What an agent's own pages are given the files of its project by.
pub trait Project: Send + Sync + std::fmt::Debug {
    /// The whole of the file at `path`, below the project's folder.
    fn file(
        &self,
        path: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<u8>, NoFile>> + Send>>;
}

/// An element a page asks for files by, once it was pressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chooser {
    pub session: String,
    pub element: i64,
}

/// What a browser that opens pages of the web is held to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Terms {
    /// The site its person is signed in to with it, where they are.
    pub site: Option<String>,
    /// The hosts its pages may keep a line open to, through which they could send unseen.
    pub lines: BTreeSet<String>,
    /// The hosts what its pages send by themselves goes to with nobody asked, every change sent
    /// there having been let.
    pub changes: Vec<String>,
    /// The tabs a password or a card's number was filled in on when each was last looked at, as a
    /// step on it began or ended.
    pub guarded: BTreeSet<String>,
    /// Whether one was on a page or a frame that was left since the step began; none where none
    /// told.
    pub left_guarded: Option<bool>,
}

/// A change a page would send, held until it is let.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    /// The browser's name for it; none for a line it would open.
    pub request: Option<String>,
    /// The page, the frame or the worker that sends it, where it is known.
    pub session: Option<String>,
    /// Its name among all that the page asks for, by which it is told that the page gave it up.
    pub network: Option<String>,
    /// Whether the page or the frame that sends it is left by it.
    pub leaves: bool,
    /// Whether that is the page, and no frame of it.
    pub whole: bool,
    /// The page that would send it: its address, the tab it is in and the which of that's it is.
    pub page: Option<(String, String, u64)>,
    /// Whether somebody is being asked about it.
    pub asked: bool,
    /// Whether it was said to wait.
    pub told: bool,
    pub method: String,
    pub address: String,
    pub fields: Vec<Field>,
    pub bytes: Option<usize>,
}

impl Terms {
    /// Whether what a page in the tab `from` sends to `address` by itself goes with nobody asked;
    /// one it is not known of which, as though it were of any.
    fn lets(&self, address: &str, from: Option<&str>) -> bool {
        let host = crate::window::address_of(address);
        let host = host.as_deref().map(crate::window::host_of);
        let guarded = match from {
            Some(from) => self.guarded.contains(from),
            None => !self.guarded.is_empty(),
        };
        !guarded && host.is_some_and(|host| self.changes.iter().any(|let_go| let_go == host))
    }
}

impl Held {
    /// Whether it is `page` that would send it.
    pub(crate) fn is_of(&self, page: &(String, u64)) -> bool {
        (self.page.as_ref()).is_some_and(|(_, tab, which)| *tab == page.0 && *which == page.1)
    }

    /// The host it goes to.
    pub(crate) fn host(&self) -> Option<String> {
        let address = crate::window::address_of(&self.address)?;
        Some(crate::window::host_of(&address).to_owned())
    }

    /// Where to, without what follows the path, which may hold what nobody is to be shown.
    pub(crate) fn place(&self) -> String {
        let address = self.address.split(['?', '#']).next().unwrap_or_default();
        cut(&tidy(address), 300)
    }

    /// Let it be sent.
    pub(crate) fn go(&self, wire: &Wire) {
        if let Some(request) = &self.request {
            wire.tell(
                None,
                "Fetch.continueRequest",
                json!({ "requestId": request }),
            );
        }
    }

    /// Have it be sent nowhere.
    pub(crate) fn fail(&self, wire: &Wire) {
        if let Some(request) = &self.request {
            stop(wire, request);
        }
    }
}

/// What tells of a line a page would open.
const LINES: &str = include_str!("scripts/lines.js");

/// The name it tells the host by.
const LINE: &str = "oathLine";

/// The name it tells by of one that a page of the web would open beside the agent's own.
const BESIDE: &str = "oathBeside";

/// Whoever made what does not say: nobody it is taken for.
const NOBODY: &str = "a page with no address";

/// Whether a password or a payment card's number is filled in on a page, by the kind its fields say
/// they are. It is a function alone, to be called or to be written into another.
pub(crate) const GUARDED: &str = include_str!("scripts/guarded.js");

/// The name a page that is being left tells that by, and the world it does so from, which its own
/// scripts do not reach. A browser answers nothing of a page that is being left.
const LEFT: &str = "oathLeft";
const WATCH: &str = "oath-watch";

/// Where a line that may not be opened is opened to: nowhere, by a name nothing has.
const NO_LINE: [&str; 2] = ["wss://line.invalid/", "https://line.invalid/"];

/// The most changes held at a time. **Provisional**.
const MOST_HELD: usize = 50;

/// Have what comes up in `session`, a page, a frame or a worker, open no line unasked: its person is
/// signed in there, by `terms`.
pub(crate) fn hold_lines(wire: &Wire, session: &str, terms: &Terms, is_a_page: bool) {
    wire.tell(
        Some(session),
        "Network.setBypassServiceWorker",
        json!({ "bypass": true }),
    );
    bind(wire, session, LINE);
    for host in &terms.lines {
        let_lines(wire, session, host);
    }
    guard(wire, session, LINE, "", is_a_page);
}

/// Have what comes up in `session`, in a browser of the agent's own pages, open a line where it likes
/// if it is one of these, and to its own host alone if it is of the web: `maker` is the host of
/// whoever made what does not say itself whose it is.
fn guard_lines(wire: &Wire, session: &str, maker: &str, is_a_page: bool) {
    bind(wire, session, BESIDE);
    guard(wire, session, BESIDE, maker, is_a_page);
}

fn bind(wire: &Wire, session: &str, name: &str) {
    wire.tell(Some(session), "Runtime.addBinding", json!({ "name": name }));
}

fn guard(wire: &Wire, session: &str, called: &str, maker: &str, is_a_page: bool) {
    let holds = called == LINE;
    let source = format!(
        "({})(\"{called}\", {holds}, {})",
        LINES.trim_end(),
        json!(maker)
    );
    let (method, params) = if is_a_page {
        (
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": source, "runImmediately": true }),
        )
    } else {
        ("Runtime.evaluate", json!({ "expression": source }))
    };
    wire.tell(Some(session), method, params);
}

/// Have the page or the frame of `session` tell, as it is left, whether what nobody sends unasked is
/// filled in on it.
pub(crate) fn hear_it_left(wire: &Wire, session: &str) {
    wire.tell(
        Some(session),
        "Runtime.addBinding",
        json!({ "name": LEFT, "executionContextName": WATCH }),
    );
    wire.tell(
        Some(session),
        "Page.addScriptToEvaluateOnNewDocument",
        json!({
            "source": format!(
                // A page of the browser's own, that another could not be opened, has nobody
                // to tell.
                "(() => {{ const guarded = {}; addEventListener('beforeunload', () => \
                 globalThis.{LEFT}?.(String(guarded())), {{ capture: true }}) }})()",
                GUARDED.trim_end(),
            ),
            "worldName": WATCH,
            "runImmediately": true,
        }),
    );
}

/// Have all that is asked for wait to be let, whatever asks, and what asks for a name and a password
/// be told of. It is the browser that is told so and none of its tabs, so that nothing goes as the
/// tab that asked for it is closed.
pub(crate) fn pause_all() -> (&'static str, Value) {
    (
        "Fetch.enable",
        json!({ "patterns": [{ "urlPattern": "*" }], "handleAuthRequests": true }),
    )
}

/// Let what comes up in `session` from here on open lines to `host`.
pub(crate) fn let_lines(wire: &Wire, session: &str, host: &str) {
    bind(wire, session, &format!("{LINE}${host}"));
}

/// A tab pictured for somebody who looks at it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Cast {
    /// Its session.
    pub session: String,
    /// The last picture, counted from one, and it in base64.
    pub number: u64,
    pub picture: Option<String>,
    /// What says that it was had, after which the next is made.
    pub ack: Option<Value>,
    /// When somebody last looked.
    pub looked: Instant,
}

/// A browser in a person's hands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Hands {
    /// The hosts they typed at.
    pub typed_at: BTreeSet<String>,
    /// How many files its pages had given before they had it.
    pub given_before: usize,
    /// What sites knew whoever is there by, as they took it.
    pub known_by: BTreeSet<String>,
    /// Whether they gave a page a file.
    pub gave_a_file: bool,
    /// The address they last went to themselves.
    pub goes_to: Option<String>,
}

/// What a page of the host's own is for, which is about to come up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hidden {
    /// To make a film in.
    Film,
    /// To be at a site's address with nothing of the site on it.
    Blank,
}

/// A film being made of a tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Film {
    /// The page of the host's own it is made in: its session and its target.
    pub into: String,
    pub target: String,
    /// The session of the tab it is of.
    pub of: String,
    began: Instant,
}

/// How long a film may be. **Provisional**.
const LONGEST_FILM: std::time::Duration = std::time::Duration::from_secs(600);

/// The most of what a page's scripts hold in memory is kept, in bytes.
const LARGEST_HEAP: usize = 256 << 20;

/// A page or a frame of another process, as it is spoken to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attached {
    /// The tab it is in.
    pub tab: String,
    /// The frame that is its top one.
    pub frame: String,
    /// The session of what it is a frame in; none for a tab's own page.
    pub parent: Option<String>,
    /// Whether it is a worker of the page's, and shows nothing.
    pub works: bool,
}

/// One tab.
#[derive(Debug)]
pub(crate) struct Tab {
    /// `tab-1`.
    pub name: String,
    /// The browser's name for it.
    pub target: String,
    /// The session it is spoken to by.
    pub session: String,
    pub address: String,
    pub title: String,
    /// The frames loading now.
    pub loading: HashSet<String>,
    pub references: References,
    pub log: VecDeque<Line>,
    /// How many lines were ever logged, by which each has its number.
    pub logged: u64,
    /// How many lines of it were read, or let go of.
    pub log_read: usize,
    /// How many of its errors were looked for to be told of unasked.
    pub log_told: usize,
    pub asked: VecDeque<Request>,
    /// The errors logged and the requests that failed since its page was opened.
    pub errors: usize,
    pub failures: usize,
    pub dialog: Option<Dialog>,
    /// Why its page is gone, if it broke.
    pub broke: Option<String>,
    /// How often its page has changed address, so that one that did is told.
    pub went: u64,
    /// How many documents it has had: a page may change its address and stay itself.
    pub documents: u64,
    /// Where the one before was at, whether something was done on it, and since when it is not there.
    pub before: String,
    pub before_acted: bool,
    pub turned: Instant,
    /// The browser's name for the document that is there.
    pub document: String,
    /// Whether another page was asked for in its place, which is not there yet.
    pub coming: bool,
    /// How large its view is.
    pub view: (u32, u32),
    /// Whether its pages are each to themselves the one in front.
    pub in_front: bool,
    pub chooser: Option<Chooser>,
    /// How many of a screen's pixels one of the page's is.
    pub scale: f64,
    /// How much of its size the last picture of its view was drawn at, which a place is told in;
    /// none where that was of more or less than the view, by which no place in it is told.
    pub pictured_at: Option<f64>,
    /// The browser's name for those whose tab it is, where it is another person's than the
    /// first's, and what they are called.
    pub context: Option<(String, String)>,
    /// What its pages are opened with, and the scripts that were put before theirs, each by the
    /// session it is in and the browser's name for it.
    pub prepared: Prepared,
    pub scripts: Vec<(String, String)>,
    /// What was in view when that was last told, each thing by what it is and says.
    pub shown: HashSet<u64>,
}

/// Whom requests were let go to, each by the browser's name for it: the last so many, and those
/// before them.
#[derive(Debug, Default)]
struct SentTo {
    last: HashMap<String, Option<String>>,
    before: HashMap<String, Option<String>>,
}

impl SentTo {
    /// The most of either. **Provisional**: many times what a page has under way at once.
    const MOST: usize = 5_000;

    /// `request` was let go to `host`, or to this computer where it names none.
    fn goes(&mut self, request: &str, host: Option<&str>) {
        if self.last.len() >= Self::MOST {
            self.before = std::mem::take(&mut self.last);
        }
        self.last
            .insert(request.to_owned(), host.map(str::to_owned));
    }

    /// Who had what `said` is about be sent on, where one did that is not this computer: whoever is
    /// not known for it is nobody this takes them for.
    fn sent_on_by(&self, said: &Value) -> Option<String> {
        let before = said["redirectedRequestId"].as_str()?;
        let known = self.last.get(before).or_else(|| self.before.get(before));
        known.cloned().unwrap_or_else(|| Some(NOBODY.to_owned()))
    }
}

/// Whose each page is, where the agent's own pages are. Only so many are remembered: one that is
/// not is nobody's.
#[derive(Debug, Default)]
struct Pages {
    last: HashMap<String, Option<String>>,
    before: HashMap<String, Option<String>>,
}

impl Pages {
    /// The most of either. **Provisional**: many times what a browser has open at once.
    const MOST: usize = 1_000;

    fn is(&mut self, page: &str, host: Option<String>) {
        if self.last.len() >= Self::MOST {
            self.before = std::mem::take(&mut self.last);
        }
        self.last.insert(page.to_owned(), host);
    }

    fn of(&self, page: &str) -> Option<&Option<String>> {
        self.last.get(page).or_else(|| self.before.get(page))
    }
}

/// What is asked for and is not decided yet, since the browser has yet to say by which page.
#[derive(Debug, Clone)]
pub(crate) struct Asking {
    /// The session it was told of in.
    pub session: Option<String>,
    /// What the browser said of it.
    pub said: Value,
    /// Since when that is waited for.
    pub since: Instant,
}

impl Asking {
    /// Whether the browser has had time enough to say.
    pub(crate) fn is_late(&self) -> bool {
        self.since.elapsed() > SAYS_BY_WHICH
    }
}

/// How long the browser has to say which page asks this computer for something. **Provisional**: it
/// says so within milliseconds, and what it has not said by then it says never.
const SAYS_BY_WHICH: Duration = Duration::from_secs(3);

/// A page about to go somewhere nobody was asked about, held until somebody is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Leaving {
    pub request: String,
    /// Its name among all that the page asks for.
    pub network: Option<String>,
    /// The tab it is in.
    pub tab: String,
    /// Where to.
    pub address: String,
}

/// A page about to be left for another while something it would send is still to be said of: held,
/// and taken up once that was, since what is not sent by then is lost with its page.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Later {
    /// The page: the tab it is in and the which of that's it is.
    pub page: (String, u64),
    /// What speaks to it.
    pub session: Option<String>,
    /// What the browser asked, as it did.
    pub said: Value,
    /// Whether the page went by itself, no step being done and nobody having it: nobody is asked
    /// where one may go then.
    pub by_itself: bool,
}

/// How far a page is on its way out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Out {
    /// It is left as soon as what somebody is being asked about was said of.
    OnceSaid,
    /// It was let go: the browser's name for what is asked for in its place, by which it is told that
    /// nothing came of that.
    Asked(Option<String>),
    /// It is being opened anew.
    Anew,
}

#[derive(Debug, Default)]
pub(crate) struct Known {
    /// Whose its pages are; none for a window its person signs in in, which nothing holds.
    pub whose: Option<Whose>,
    /// The most pixels a side whoever is shown a picture of a view sees of it, by which one of a
    /// larger is drawn smaller: a place they tell is in what they saw. None says nothing of it.
    pub pictures_within: Option<u32>,
    /// The hosts outside the agent's own its pages were let ask, and those they were not, with
    /// why.
    pub reaches: BTreeSet<String>,
    pub refused: BTreeMap<String, String>,
    /// The host each frame's page is of, and the session it is spoken to by.
    frames: HashMap<String, String>,
    /// The frames whose page is this computer's, by its address.
    here_too: HashSet<String>,
    /// What each frame is in, and what each tab was opened by, by their names among frames.
    inside: HashMap<String, String>,
    /// The pages of the web on their way, by the browser's name for each: the frame it is for and its
    /// host.
    coming: HashMap<String, (String, String)>,
    /// Whose each page is that is or was there, by the browser's name for it: the host of one of the
    /// web, and none for one of the agent's own.
    pages: Pages,
    /// The worker each session is of: one is told of in several, and is gone with the last.
    workers: HashMap<String, String>,
    /// The workers that asked for something in no tab's name, by the browser's name for that.
    asked_by: Pages,
    /// When a page of the web was last left.
    web_left: Option<Instant>,
    /// Whom each request was let go to, where the agent's own pages are, by which one that is sent on
    /// is known for theirs.
    sent_to: SentTo,
    /// The hosts what a page only reports was not sent to, each told of once.
    unreported: HashSet<String>,
    framed: HashMap<String, String>,
    /// The tabs something was done in on the page that is there, with how often each had turned.
    pub acted: HashMap<String, u64>,
    /// The hosts pages sent something to by themselves, before anything was done there.
    talks: HashSet<String>,
    /// The names and passwords addresses were opened with, by the origin asked with them, and those
    /// that were given and asked for again.
    pub passwords: HashMap<String, (String, String)>,
    tried: HashSet<String>,
    /// The hosts whose own certificates somebody trusted, each with its port.
    pub trusted: HashSet<String>,
    /// The last whose certificate was not, and why.
    pub untrusted: Option<Untrusted>,
    /// The address the page of each tab was last asked for at.
    page_asked: HashMap<String, String>,
    /// Where its pages may go, each by its host; none where it is not asked about.
    pub sites: Option<Vec<String>>,
    /// Whether a step is being done, so that where it leads can be asked about.
    pub working: bool,
    /// Where that leads, held.
    pub leaving: Option<Leaving>,
    /// What it is held to, where its person is signed in with it.
    pub terms: Option<Terms>,
    /// The changes its pages would send, held until somebody says whether they may.
    pub changing: Vec<Held>,
    /// Those a page gave up as somebody was being asked about them, in words.
    pub given_up: Vec<String>,
    /// The pages that are left once what they would send was said of.
    pub later: Vec<Later>,
    /// Whether what was let is on its way, which its page is not left before.
    pub sending: bool,
    /// The pages on their way out, by the tab of each and the which of that's it is: what one sends
    /// from there on could be answered by nobody in time.
    pub going: Vec<((String, u64), Out)>,
    /// Whether the step being done went on to another page once though somebody had said no: a page
    /// that sends something and goes on, again and again, has them asked twice and no more.
    pub went_on: bool,
    /// The page the step being done leaves, whatever it would send.
    pub departs: Option<(String, u64)>,
    /// The address that step goes to, and the browser's name for the document asked for there: one
    /// that came of no more than that is one nothing was done on.
    pub goes_to: Option<String>,
    pub came_of: Option<String>,
    /// What somebody said no to in the step being done, each once: the same is not asked about again
    /// before the next, and after the second no nothing is.
    pub refusals: Vec<BTreeSet<String>>,
    /// The frames that are gone of pages something was done on, and the workers that were ended, the
    /// newest last: what one sent just before may be heard of after.
    pub gone: VecDeque<String>,
    /// What is asked for by the page that is there or by the one before it, the browser not having
    /// said yet by which.
    pub by_which: Vec<Asking>,
    /// Whether somebody looks again at these once the browser has had its time to say.
    looked_at_again: bool,
    /// The tab whose page is gone for good once what it would send was said of: that is asked once,
    /// whatever it goes on sending.
    pub closing: Option<String>,
    pub tabs: Vec<Tab>,
    /// The tab steps are done in, by its name.
    pub here: Option<String>,
    opened: u64,
    asked: u64,
    /// The pages and the frames of other processes, by their sessions.
    pub sessions: HashMap<String, Attached>,
    pub downloads: Vec<Download>,
    /// The hosts pages have asked anything of.
    pub hosts: HashSet<String>,
    /// What happened that whoever asked for the last step has not been told.
    pub news: Vec<String>,
    /// What gives its pages the files of the agent's project, where they are its own.
    pub project: Option<std::sync::Arc<dyn Project>>,
    /// The tabs whose page a script of the agent's has run in, or could have reached.
    pub scripted: HashSet<String>,
    /// The extensions the agent loaded, by what the browser calls each.
    pub extensions: HashSet<String>,
    /// Whether its first tab is asked for. A page there before is the browser's own, which it
    /// goes on filling with what it begins with.
    pub begun: bool,
    /// Those, by their targets.
    pub before: Vec<String>,
    /// Whether the next page to open is the host's own, and what for.
    pub hiding: Option<Hidden>,
    pub filmed: Option<Film>,
    /// The session of an empty page of the host's own, and the browser's name for it, by which
    /// what a site keeps is read and put.
    pub blank: Option<(String, String)>,
    /// What is pictured for somebody who looks.
    pub cast: Option<Cast>,
    /// The person who has it, where one does.
    pub hands: Option<Hands>,
    /// How many times its pages asked for a file.
    pub choosers: u64,
    /// The other people tabs were opened for: the browser's name for each, and what they are
    /// called.
    pub contexts: Vec<(String, String)>,
    /// The origins its pages were of, for what is kept of them to be forgotten.
    pub origins: BTreeSet<String>,
    /// The lines its pages keep open, each by its name and the session it is in.
    pub lines_open: HashMap<String, String>,
    /// The addresses its pages were at, where its person is signed in with it.
    pub went_by: BTreeSet<String>,
    /// The session a trace is recorded from, and what it is read by once it is whole.
    pub traced: Option<(String, Option<String>)>,
    /// What a page's scripts hold, as it comes; empty once it is too much.
    pub heap: Option<String>,
}

/// What is known of one browser.
#[derive(Debug)]
pub struct State {
    known: Mutex<Known>,
    /// Marked whenever anything of it changes.
    changed: watch::Sender<()>,
}

impl State {
    /// Of a browser that opens pages that are `whose`, and goes only to the sites it is told of;
    /// of a window its person signs in in, where nobody is named.
    #[must_use]
    pub fn new(whose: Option<Whose>) -> Self {
        Self {
            known: Mutex::new(Known {
                whose,
                sites: whose.map(|_| Vec::new()),
                terms: whose
                    .is_some_and(|whose| whose != Whose::Own)
                    .then(Terms::default),
                ..Known::default()
            }),
            changed: watch::Sender::new(()),
        }
    }
}

impl Known {
    /// The tab steps are done in.
    pub(crate) fn here(&self) -> Option<&Tab> {
        let here = self.here.as_deref()?;
        self.tabs.iter().find(|tab| tab.name == here)
    }

    /// The same, to change.
    pub(crate) fn here_mut(&mut self) -> Option<&mut Tab> {
        let here = self.here.clone()?;
        self.tabs.iter_mut().find(|tab| tab.name == here)
    }

    /// `address` as whoever works it is told of one: in its own letters, and where its person is
    /// signed in with nothing in it by which a sign-in goes from one page to another.
    pub(crate) fn told_as(&self, address: &str) -> String {
        told_as(address, self.as_them().is_some())
    }

    /// Whether its pages are the agent's own, where what is asked about is whom they ask and not
    /// what they send.
    pub(crate) fn is_its_own(&self) -> bool {
        self.whose == Some(Whose::Own) && self.terms.is_none()
    }

    /// The site its person is signed in to with it, where they are.
    pub(crate) fn as_them(&self) -> Option<&str> {
        self.terms.as_ref()?.site.as_deref()
    }

    /// The host of the web whoever is in `frame` is of: its page's, or where that has no address of
    /// its own, as an empty one has not, that of what it is in or was opened by. None for a page of
    /// this computer's, and for what is in one.
    fn behind(&self, frame: &str) -> Option<&String> {
        let mut frame = frame;
        for _ in 0..64 {
            if let Some(host) = self.frames.get(frame) {
                return Some(host);
            }
            if self.here_too.contains(frame) {
                return None;
            }
            frame = self.inside.get(frame)?;
        }
        None
    }

    /// `frame` is of a page of `host` of the web from here on, or of none of the web.
    fn is_of(&mut self, frame: &str, host: Option<String>) {
        let was = match host {
            Some(host) => self.frames.insert(frame.to_owned(), host).is_none(),
            None => self.frames.remove(frame).is_some(),
        };
        if was && !self.frames.contains_key(frame) {
            self.web_left = Some(Instant::now());
        }
    }

    /// The page in `frame` is there no more. What it made that has no address of its own, as a window
    /// it opened and wrote in, stays of it.
    fn hands_down(&mut self, frame: &str) {
        if !self.is_its_own() {
            return;
        }
        let host = self.frames.get(frame).cloned();
        if host.is_none() && !self.here_too.contains(frame) {
            return;
        }
        let has_its_own = |known: &Self, one: &str| {
            known.frames.contains_key(one) || known.here_too.contains(one)
        };
        let made: Vec<String> = (self.inside.keys())
            .filter(|one| {
                let mut one = one.as_str();
                (0..64).any(|_| {
                    if has_its_own(self, one) {
                        return false;
                    }
                    let Some(of) = self.inside.get(one) else {
                        return false;
                    };
                    one = of;
                    of == frame
                })
            })
            .cloned()
            .collect();
        for one in made {
            if host.is_none() {
                self.here_too.insert(one);
            } else {
                self.is_of(&one, host.clone());
            }
        }
    }

    /// The frames in `frame`, and those in these, that are of its page and go with it: no window one
    /// opened is.
    fn forgets_what_is_in(&mut self, frame: &str) {
        if !self.is_its_own() {
            return;
        }
        let of: HashSet<String> = (self.inside.iter())
            .filter(|(one, of)| {
                *of == frame
                    && !self.tabs.iter().any(|tab| tab.target == **one)
                    && !self.workers.values().any(|worker| worker == *one)
            })
            .map(|(one, _)| one.clone())
            .collect();
        for one in of {
            self.forgets_what_is_in(&one);
            self.forgets(&one);
        }
    }

    /// `frame` is there no more.
    fn forgets(&mut self, frame: &str) {
        self.is_of(frame, None);
        self.here_too.remove(frame);
        self.inside.remove(frame);
        self.framed.remove(frame);
        let coming = self.coming.len();
        self.coming.retain(|_, (of, _)| of != frame);
        if self.coming.len() < coming {
            self.web_left = Some(Instant::now());
        }
    }

    /// Whether a page of the web is about in the agent's own browser: there, on its way, or there a
    /// moment ago. What it asks for as it comes or goes may be heard of before or after the page is.
    fn is_the_web_about(&self) -> bool {
        !(self.frames.is_empty() && self.coming.is_empty())
            || self.web_left.is_some_and(|left| left.elapsed() <= LATE)
    }

    /// Whether it is to be shown that what the browser `said` is asked for by one of the agent's own
    /// pages: while one of the web is about, and wherever one says that it is.
    fn is_to_be_shown(&self, said: &Value) -> bool {
        self.is_its_own() && (self.is_the_web_about() || names(said).any(|host| !is_here(&host)))
    }

    /// The document the browser calls `page` was asked for, for `frame`, at `host` where that is not
    /// this computer: one sent on is asked for again by the same name.
    fn is_coming(&mut self, page: &str, frame: &str, host: Option<&str>) {
        let was = match host {
            Some(host) => {
                let coming = (frame.to_owned(), host.to_owned());
                self.coming.insert(page.to_owned(), coming);
                return;
            }
            None => self.coming.remove(page),
        };
        if was.is_some() {
            self.web_left = Some(Instant::now());
        }
    }

    /// The host of the web whose page is on its way into `frame` or into what that is in.
    fn comes_into(&self, frame: &str) -> Option<&String> {
        let mut frame = frame;
        for _ in 0..64 {
            let mut coming = self.coming.values();
            if let Some((_, host)) = coming.find(|(into, _)| into == frame) {
                return Some(host);
            }
            frame = self.inside.get(frame)?;
        }
        None
    }

    /// By whose page what the browser `said` is asked for, where one of the web is about: the agent's
    /// own only where that is shown, by the request itself or by what the browser says of it. Where a
    /// frame is by now shows nothing, since the two are told of by ways of their own.
    fn by_whom(&self, said: &Value) -> By {
        let frame = said["frameId"].as_str().unwrap_or_default();
        if let Some(host) = names(said).find(|host| !is_here(host)) {
            return By::Web(host);
        }
        if names(said).next().is_some() {
            return By::Own;
        }
        let nobodys = || NOBODY.to_owned();
        if said["resourceType"] == "Document" {
            // The browser goes there itself, and says of none that had it go but of the address a step
            // or a person gives.
            let address = said["request"]["url"].as_str().unwrap_or_default();
            let by_hand = (self.hands.as_ref()).and_then(|hands| hands.goes_to.as_deref());
            let by_step =
                self.came_of.is_some() && self.came_of.as_deref() == said["networkId"].as_str();
            if by_step || by_hand.and_then(|to| to.split('#').next()) == Some(address) {
                return By::Own;
            }
            if !(self.framed.contains_key(frame) || self.inside.contains_key(frame)) {
                return By::Unsaid;
            }
            // A window a page opened and a frame in it lead it elsewhere as it does itself, and to a
            // machine of its person's network neither may.
            if outside(address).is_some_and(|host| is_near(&host)) {
                return By::Web(nobodys());
            }
            let of_the_web = self.behind(frame).or_else(|| self.comes_into(frame));
            return match of_the_web.or_else(|| self.behind(self.inside.get(frame)?)) {
                Some(host) => By::Web(host.clone()),
                None => By::Own,
            };
        }
        // What has no name among what pages ask for is never said to be any page's.
        let Some(name) = said["networkId"].as_str() else {
            return By::Web(self.behind(frame).cloned().unwrap_or_else(nobodys));
        };
        let asked = (self.tabs.iter())
            .flat_map(|tab| tab.asked.iter().rev())
            .find(|request| request.id.0 == name);
        let Some(asked) = asked else {
            let worker = self.asked_by.of(name).and_then(Option::as_deref);
            return worker.map_or(By::Unsaid, |worker| match self.behind(worker) {
                Some(host) => By::Web(host.clone()),
                None => By::Own,
            });
        };
        let whose = if asked.of.is_empty() {
            // A worker's, which is told of in a session of its own, or its script, which is asked for
            // in that of the page that makes it.
            let worker = self.sessions.get(&asked.id.1).filter(|of| of.works);
            let made_by = asked.made_by.as_deref().and_then(host_of);
            (worker.map(|of| self.behind(&of.frame).cloned()))
                .or_else(|| made_by.map(|host| Some(host).filter(|host| !is_here(host))))
        } else {
            self.pages.of(&asked.of).cloned()
        };
        match whose {
            Some(None) => By::Own,
            Some(Some(host)) => By::Web(host),
            None => By::Web(nobodys()),
        }
    }

    /// What `session` is of among frames: a page, a frame of another process or a worker.
    fn frame_of(&self, session: &str) -> Option<&str> {
        let known = self.sessions.get(session).map(|of| of.frame.as_str());
        known.or_else(|| {
            let mut framed = self.framed.iter();
            framed
                .find(|(_, of)| *of == session)
                .map(|(frame, _)| frame.as_str())
        })
    }

    /// Whether what is in `session` may keep no line open to `address`: a page of the web beside the
    /// agent's own, to any host but its own.
    fn may_not_speak_to(&self, session: Option<&str>, address: &str) -> bool {
        if self.whose != Some(Whose::Own) {
            return false;
        }
        let from = session
            .and_then(|session| self.frame_of(session))
            .and_then(|frame| self.behind(frame));
        let to = host_of(address).unwrap_or_default();
        from.is_some_and(|from| from == NOBODY || name_of(from) != name_of(&to))
    }

    /// Whether no page of the web is opened in it: beside a machine of its person's own network one
    /// could do there what it liked, asked by nobody.
    fn is_beside_a_machine(&self) -> bool {
        self.whose == Some(Whose::Near) || self.as_them().is_some_and(is_near)
    }

    /// Whether what a page of the web in `session` sends to `address`, a `kind` that is no reading,
    /// waits to be let where nobody is signed in: once its agent has done something there, what
    /// goes to the site itself, and what goes to anybody the page had not itself told things
    /// before. A page that is only read reports to whom it likes.
    fn waits(&mut self, from: &Sender<'_>, address: &str, kind: &Value) -> bool {
        let host = host_of(address).unwrap_or_default();
        let tab = self.of(from.session).map(|tab| tab.name.clone());
        let acted = match &tab {
            // One that is, or may be, of the page before counts by what was done there.
            Some(tab) => from.is_of_before || self.was_acted_on(tab),
            None => !self.acted.is_empty() || self.is_gone(from.frame),
        };
        if !acted {
            self.talks.insert(host);
            return false;
        }
        // What is only reported is no more let than what is asked: a page can say anything so.
        kind == "Document" || self.may_go(address) || !self.talks.contains(&host)
    }

    /// Whether something was done on the page in `tab`, or on one it was opened from, whose scripts
    /// reach it.
    fn was_acted_on(&self, tab: &str) -> bool {
        let mut name = tab;
        for _ in 0..64 {
            if self.acted.contains_key(name) {
                return true;
            }
            match self.opener_of(name) {
                Some(opener) if opener != name => name = opener,
                _ => return false,
            }
        }
        true
    }

    /// The tab whose page opened `tab`, where one did that is there still.
    fn opener_of(&self, tab: &str) -> Option<&str> {
        let target = &self.tabs.iter().find(|of| of.name == tab)?.target;
        let session = self.framed.get(self.inside.get(target)?)?;
        Some(self.sessions.get(session)?.tab.as_str())
    }

    /// The tab `session` is of, itself or a frame in it.
    fn of(&mut self, session: Option<&str>) -> Option<&mut Tab> {
        let tab = &self.sessions.get(session?)?.tab;
        self.tabs.iter_mut().find(|of| of.name == *tab)
    }

    /// A step begins: a name and a password that were refused may be tried once more.
    pub(crate) fn tried_again(&mut self) {
        self.tried.clear();
        self.went_on = false;
        self.departs = None;
        self.goes_to = None;
        self.came_of = None;
        self.refusals.clear();
        self.closing = None;
        self.going.retain(|(_, way)| *way != Out::OnceSaid);
    }

    /// The page steps are done on: the tab it is in and the which of that's it is.
    pub(crate) fn page_here(&self) -> Option<(String, u64)> {
        self.here().map(|tab| (tab.name.clone(), tab.documents))
    }

    /// Whether somebody's answer has a page left.
    pub(crate) fn leaves_once_said(&self) -> bool {
        !self.later.is_empty() || self.going.iter().any(|(_, way)| *way == Out::OnceSaid)
    }

    /// Forget that something was done in each tab whose page has turned to another since: another
    /// document, and not another address of the same.
    pub(crate) fn forget_what_was_left(&mut self) {
        let tabs = &self.tabs;
        (self.acted).retain(|name, documents| {
            tabs.iter()
                .any(|tab| tab.name == *name && tab.documents == *documents)
        });
    }

    /// Whether the step being done waits for somebody to say whether its page may go on.
    pub(crate) fn is_held(&self) -> bool {
        self.leaving.is_some() || !self.changing.is_empty()
    }

    /// Whether the page is about to be left once somebody says that it may be, and answers nothing
    /// until then.
    pub(crate) fn is_being_left(&self) -> bool {
        self.leaving.is_some()
            || self.changing.iter().any(|held| held.leaves && !held.asked)
            || self.later.iter().any(|later| {
                self.here.as_ref() == Some(&later.page.0)
                    && (self.changing.iter()).any(|held| held.is_of(&later.page) && !held.asked)
            })
    }

    /// The page in the tab `session` is of: that tab, and the which of its it is.
    fn page_of(&mut self, session: Option<&str>) -> Option<(String, u64)> {
        self.of(session)
            .map(|tab| (tab.name.clone(), tab.documents))
    }

    /// Whether the page in `session` waits to be left, as the browser `said` it would be: while
    /// anything it would send is to be said of. A person who has it goes where they like at once.
    fn waits_to_go(&mut self, session: Option<&str>, said: &Value) -> bool {
        let Some(page) = self.page_of(session) else {
            return false;
        };
        let holds = self.changing.iter().any(|held| held.is_of(&page));
        if self.hands.is_some() || !(holds || self.sending) {
            return false;
        }
        self.later.push(Later {
            page,
            session: session.map(str::to_owned),
            said: said.clone(),
            by_itself: !self.working,
        });
        // With somebody being asked already, what it sends from here on comes too late.
        self.sends_no_more();
        true
    }

    /// Have what a page would send from here on, that is left once somebody said of what it would
    /// send so far, be refused: it comes too late to be asked about.
    pub(crate) fn sends_no_more(&mut self) {
        let leaves = (self.later.iter()).map(|later| &later.page);
        let pages: Vec<(String, u64)> = (leaves.chain(&self.departs))
            .filter(|page| {
                self.changing
                    .iter()
                    .any(|held| held.asked && held.is_of(page))
            })
            .cloned()
            .collect();
        for page in pages {
            if !self.going.iter().any(|(going, _)| *going == page) {
                self.going.push((page, Out::OnceSaid));
            }
        }
    }

    /// Note that somebody said no to `held` in the step being done.
    pub(crate) fn was_refused(&mut self, held: &[Held]) {
        let named = held
            .iter()
            .map(|held| format!("{} {}", held.method, held.place()));
        self.refusals.push(named.collect());
    }

    /// The page in `session` turns elsewhere, and goes no more where it would have before.
    fn turns(&mut self, wire: &Wire, session: Option<&str>) {
        let Some(page) = self.page_of(session) else {
            return;
        };
        self.gives_up_going(wire, |of| of.0 == page.0);
        let before = |held: &Held| held.whole && held.is_of(&page);
        for held in self.changing.iter().filter(|held| before(held)) {
            held.fail(wire);
        }
        self.gave_up(before);
    }

    /// Have each page that waits to be left and `is` one stay.
    pub(crate) fn gives_up_going(&mut self, wire: &Wire, is: impl Fn(&(String, u64)) -> bool) {
        self.later.retain(|later| {
            let gone = is(&later.page);
            if gone && let Some(request) = later.said["requestId"].as_str() {
                stop(wire, request);
            }
            !gone
        });
        (self.going).retain(|(page, way)| *way != Out::OnceSaid || !is(page));
    }

    /// The page in `session` is on its way out from here on, by `way`.
    pub(crate) fn is_going(&mut self, session: Option<&str>, way: Out) {
        if let Some(page) = self.page_of(session) {
            self.going.retain(|(going, _)| *going != page);
            self.going.push((page, way));
        }
    }

    /// No page is left any more for what somebody says, as a step is over.
    pub(crate) fn gives_up_waiting(&mut self) {
        self.going.retain(|(_, way)| *way != Out::OnceSaid);
    }

    /// Whether `held` is of a page on its way out, or of one that is gone.
    fn is_left(&self, held: &Held) -> bool {
        let is_gone = held.page.as_ref().is_some_and(|(_, tab, which)| {
            (self.tabs.iter()).any(|of| of.name == *tab && of.documents > *which)
        });
        is_gone || self.going.iter().any(|(page, _)| held.is_of(page))
    }

    /// Have each page go that waited for what it would send to be said of, all of that having been.
    pub(crate) fn go_after(&mut self, wire: &Wire) {
        if self.sending {
            return;
        }
        while let Some(at) = self.later.iter().position(|later| {
            self.hands.is_some() || !self.changing.iter().any(|held| held.is_of(&later.page))
        }) {
            let later = self.later.remove(at);
            (self.going).retain(|(page, way)| *way != Out::OnceSaid || *page != later.page);
            // It is decided as it would have been then: one that went by itself has nobody asked.
            let working = self.working;
            self.working &= !later.by_itself;
            paused(self, wire, later.session.as_deref(), &later.said);
            self.working = working;
        }
    }

    /// Whether `frame` was of a page something was done on, or is a worker, and is gone.
    fn is_gone(&self, frame: &str) -> bool {
        self.gone.iter().any(|gone| gone == frame)
    }

    /// `frame`, spoken to by `session`, is gone, and what it sent before may be heard of yet.
    fn frame_goes(&mut self, session: Option<&str>, frame: &str) {
        let acted = (self.page_of(session)).is_some_and(|(tab, _)| self.was_acted_on(&tab));
        if acted {
            self.is_ended(frame);
        }
    }

    /// The frame or the worker the browser calls `name` is no more, and what it sent before may be
    /// heard of yet.
    pub(crate) fn is_ended(&mut self, name: &str) {
        if self.is_gone(name) {
            return;
        }
        if self.gone.len() == KEPT {
            self.gone.pop_front();
        }
        self.gone.push_back(name.to_owned());
    }

    /// The page in `tab` broke: nothing it asked for comes to anything.
    fn broke(&mut self, wire: &Wire, tab: &str) {
        let of_it = |held: &Held| held.page.as_ref().is_some_and(|(_, of, _)| of == tab);
        for held in self.changing.iter().filter(|held| of_it(held)) {
            held.fail(wire);
        }
        self.gave_up(of_it);
        self.gives_up_going(wire, |page| page.0 == tab);
        self.going.retain(|(page, _)| page.0 != tab);
    }

    /// Tell of what each of `held` would have sent, `how` it was not.
    fn was_not_sent<'a>(&mut self, held: impl Iterator<Item = &'a Held>, how: &str) {
        let what: Vec<String> = held
            .map(|held| format!("{} {}", held.method, held.place()))
            .collect();
        if !what.is_empty() {
            let would = if self.is_its_own() { "ask for" } else { "send" };
            self.news(format!(
                "the page would {would} {} {how}, and it was not",
                what.join(", ")
            ));
        }
    }

    /// Whether each of `asked`, by its name among all that pages ask for, was answered or failed.
    pub(crate) fn have_come(&self, asked: &[String]) -> bool {
        !(self.tabs.iter().flat_map(|tab| &tab.asked))
            .any(|request| request.outcome == Outcome::Waiting && asked.contains(&request.id.0))
    }

    /// Close the tab `session` is in, or was opened by, which sends where nobody can see.
    fn cut_off(&mut self, wire: &Wire, session: Option<&str>) {
        let of = self.of(session).map(|tab| tab.target.clone());
        // A worker several share is of no one tab: it is ended itself, and where all are of the one
        // site they are.
        let itself = session.and_then(|session| self.frame_of(session));
        let targets: Vec<String> = match (of, itself) {
            (Some(target), _) => vec![target],
            (None, Some(worker)) if self.as_them().is_none() => vec![worker.to_owned()],
            _ => self.tabs.iter().map(|tab| tab.target.clone()).collect(),
        };
        for target in targets {
            wire.tell(None, "Target.closeTarget", json!({ "targetId": target }));
        }
        self.news("the page opened a line nobody was told of, and was closed".to_owned());
    }

    /// Hold `change` until somebody says whether it may be sent. One a page sends by itself, no step
    /// being done, goes where every change to there was let and no password or card's number is
    /// filled in, and else waits for the next step to be asked about with it.
    pub(crate) fn change(&mut self, wire: &Wire, mut change: Held) {
        if change.page.is_none() {
            change.page = (self.of(change.session.as_deref()))
                .map(|tab| (tab.address.clone(), tab.name.clone(), tab.documents));
        }
        let from = change.page.as_ref().map(|(_, tab, _)| tab.clone());
        let let_go =
            (self.terms.as_ref()).is_some_and(|terms| terms.lets(&change.address, from.as_deref()));
        // What a person has their own page send is theirs to.
        let let_go = let_go || self.hands.is_some();
        if !self.working && let_go && change.request.is_some() {
            change.go(wire);
            if change.whole {
                let way = Out::Asked(change.network.clone());
                self.is_going(change.session.as_deref(), way);
            }
            return;
        }
        let what = format!("{} {}", change.method, change.place());
        let would = if self.is_its_own() { "ask for" } else { "send" };
        // Its page would be gone before anybody answered.
        if !change.whole && self.is_left(&change) {
            change.fail(wire);
            self.was_not_sent(std::iter::once(&change), "as it was left");
            return;
        }
        // Whoever said no said it of the same again, and is not asked without end.
        if self.working
            && (self.refusals.len() > 1 || self.refusals.iter().any(|no| no.contains(&what)))
        {
            change.fail(wire);
            self.was_not_sent(std::iter::once(&change), "after a no");
            return;
        }
        if self.changing.len() >= MOST_HELD {
            change.fail(wire);
            self.news(format!(
                "the page would {would} {what}, one too many to wait, and it was not"
            ));
            return;
        }
        if !self.working {
            self.news(format!(
                "the page would {would} {what} by itself; it waits, and is asked about with the \
                 next step"
            ));
            change.told = true;
        }
        self.changing.push(change);
    }

    /// Forget each change held that `is` one the page gave up, and nobody can send any more.
    fn gave_up(&mut self, is: impl Fn(&Held) -> bool) {
        let mut given_up = Vec::new();
        self.changing.retain(|held| {
            let gone = is(held);
            if gone && held.asked {
                given_up.push(format!("{} {}", held.method, held.place()));
            }
            !gone
        });
        self.given_up.extend(given_up);
    }

    /// Whether `address` is at the site itself, where there is one its person is signed in to, and
    /// not at another they signed in through.
    fn is_the_sites(&self, address: &str) -> bool {
        let Some(site) = self.as_them() else {
            return true;
        };
        host_of(address).is_none_or(|host| crate::keeps::is_of(name_of(&host), site))
    }

    /// Whether a page of the site sends its person on, or one it sent them to does: that is how a
    /// sign-in goes through another site, and nobody follows a link there.
    fn is_on_the_way(&self, said: &Value) -> bool {
        let to = host_of(said["request"]["url"].as_str().unwrap_or_default());
        let from = said["frameId"]
            .as_str()
            .and_then(|frame| self.frames.get(frame));
        said["redirectedRequestId"].is_string() || (to.is_some() && to.as_ref() == from)
    }

    /// Whether a page may go to `address` with nobody asked.
    fn may_go(&self, address: &str) -> bool {
        let Some(sites) = &self.sites else {
            return true;
        };
        match host_of(address) {
            Some(host) => {
                let host = match host.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
                    Some((numbers, _)) => numbers,
                    None => host.split(':').next().unwrap_or(&host),
                };
                sites.iter().any(|site| {
                    host == site
                        || host
                            .strip_suffix(site.as_str())
                            .is_some_and(|below| below.ends_with('.'))
                })
            }
            // What a page makes itself is nobody's site.
            None => {
                address.starts_with("about:")
                    || address.starts_with("blob:")
                    || address
                        .strip_prefix("chrome-extension://")
                        .and_then(|rest| rest.split('/').next())
                        .is_some_and(|id| self.extensions.contains(id))
            }
        }
    }

    pub(crate) fn news(&mut self, news: String) {
        if self.news.len() < 50 {
            self.news.push(news);
        }
    }
}

impl Tab {
    fn log(&mut self, level: Level, text: &str, from: Option<String>, of_a_request: bool) {
        if level == Level::Error && !of_a_request {
            self.errors += 1;
        }
        if self.log.len() == KEPT {
            self.log.pop_front();
            self.log_read = self.log_read.saturating_sub(1);
            self.log_told = self.log_told.saturating_sub(1);
        }
        self.logged += 1;
        self.log.push_back(Line {
            level,
            text: cut(&tidy(text), LONGEST_LINE),
            from,
            of_a_request,
        });
    }

    /// Forget what it logged and asked for, and each name a reading gave a thing on its page.
    pub(crate) fn forget(&mut self) {
        self.log.clear();
        (self.log_read, self.log_told) = (0, 0);
        self.asked.clear();
        (self.errors, self.failures) = (0, 0);
        self.references.forget(None);
        self.chooser = None;
        self.went += 1;
    }

    fn request(&mut self, id: &Value, session: Option<&str>) -> Option<&mut Request> {
        let (id, session) = (id.as_str()?, session?);
        self.asked
            .iter_mut()
            .rev()
            .find(|request| request.id.0 == id && request.id.1 == session)
    }

    /// How many of what it asked for are still to come, and might change what it shows.
    pub(crate) fn waiting(&self) -> usize {
        self.asked
            .iter()
            .filter(|request| {
                request.outcome == Outcome::Waiting
                    && !request.lasts
                    && !request.apart
                    // One nobody has answered for so long is one held open on purpose.
                    && request.began.elapsed().as_secs() < 5
            })
            .count()
    }

    /// Its page is another's from here on.
    pub(crate) fn turned_to(&mut self, address: &str) {
        self.before = std::mem::replace(&mut self.address, address.to_owned());
        self.turned = Instant::now();
        self.went += 1;
        self.documents += 1;
        self.coming = false;
        self.references.forget(None);
        self.shown.clear();
        self.chooser = None;
        self.errors = 0;
        self.failures = 0;
        self.broke = None;
    }
}

impl State {
    pub(crate) fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whoever waits for something to change waits on this.
    pub(crate) fn changes(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Look again at what waits for the browser to say by which page it is asked for, once it has had
    /// its time to: nothing else may happen by then that would have it decided.
    pub(crate) fn looks_again(state: &Arc<Self>, wire: &Wire) {
        let mut known = state.known();
        if known.looked_at_again || !known.is_its_own() || known.by_which.is_empty() {
            return;
        }
        known.looked_at_again = true;
        drop(known);
        let (state, wire) = (Arc::downgrade(state), wire.weak());
        tokio::spawn(async move {
            tokio::time::sleep(SAYS_BY_WHICH + Duration::from_millis(50)).await;
            let (Some(state), Some(wire)) = (state.upgrade(), wire.wire()) else {
                return;
            };
            let mut known = state.known();
            known.looked_at_again = false;
            known.decides(&wire, false);
            drop(known);
            state.changed.send_replace(());
            Self::looks_again(&state, &wire);
        });
    }

    /// Take in what the browser says happened, and answer what has to be answered at once.
    pub fn hear(&self, wire: &Wire, event: &Event) {
        let session = event.session.as_deref();
        let said = &event.params;
        let mut known = self.known();
        match event.method.as_str() {
            "Target.attachedToTarget" => attached(&mut known, wire, session, said),
            "Target.detachedFromTarget" => detached(&mut known, wire, said),
            "Target.targetInfoChanged" => {
                let info = &said["targetInfo"];
                if let Some(tab) = known
                    .tabs
                    .iter_mut()
                    .find(|tab| info["targetId"] == tab.target.as_str())
                {
                    tab.title = tidy(info["title"].as_str().unwrap_or_default());
                }
            }
            "Inspector.targetCrashed" | "Target.targetCrashed" => {
                let broke = known.of(session).map(|tab| {
                    tab.broke = Some("the page broke, and is gone".to_owned());
                    tab.loading.clear();
                    tab.name.clone()
                });
                if let Some(tab) = broke {
                    known.broke(wire, &tab);
                }
            }
            "Fetch.requestPaused" => paused(&mut known, wire, session, said),
            "Page.frameAttached" => {
                if let (Some(frame), Some(parent)) =
                    (said["frameId"].as_str(), said["parentFrameId"].as_str())
                {
                    known.inside.insert(frame.to_owned(), parent.to_owned());
                }
                if let (Some(frame), Some(session)) = (said["frameId"].as_str(), session) {
                    known.framed.insert(frame.to_owned(), session.to_owned());
                }
            }
            "Page.fileChooserOpened" => {
                known.choosers += 1;
                if let (Some(tab), Some(session), Some(element)) =
                    (known.of(session), session, said["backendNodeId"].as_i64())
                {
                    tab.chooser = Some(Chooser {
                        session: session.to_owned(),
                        element,
                    });
                    known.news(
                        "the page asks for a file; file_upload with no `ref` gives it one"
                            .to_owned(),
                    );
                }
            }
            // One that a page of the web beside the agent's own would have.
            "Runtime.bindingCalled" if said["name"] == BESIDE => {
                let to = host_of(said["payload"].as_str().unwrap_or_default());
                let to = cut(&tidy(&to.unwrap_or_default()), 200);
                known.news(format!(
                    "a page of the web wanted to keep a line open to {to}, and was not let: beside \
                     your own pages one keeps a line to its own host alone"
                ));
            }
            "Runtime.bindingCalled" if said["name"] == LINE => {
                let address = said["payload"].as_str().unwrap_or_default().to_owned();
                known.change(
                    wire,
                    Held {
                        request: None,
                        session: session.map(str::to_owned),
                        network: None,
                        leaves: false,
                        whole: false,
                        page: None,
                        asked: false,
                        told: false,
                        method: "LINE".to_owned(),
                        address,
                        fields: Vec::new(),
                        bytes: None,
                    },
                );
            }
            "Runtime.bindingCalled" if said["name"] == LEFT => {
                if let Some(terms) = &mut known.terms {
                    let guarded = said["payload"] != "false";
                    terms.left_guarded = Some(guarded || terms.left_guarded == Some(true));
                }
            }
            // One such page opened all the same, by a way round what refuses it.
            "Network.webSocketCreated" | "Network.webTransportCreated"
                if !NO_LINE.contains(&said["url"].as_str().unwrap_or_default())
                    && known
                        .may_not_speak_to(session, said["url"].as_str().unwrap_or_default()) =>
            {
                known.cut_off(wire, session);
            }
            // One was opened that nobody was told of, by a way round what tells of them.
            "Network.webSocketCreated" | "Network.webTransportCreated"
                if known.as_them().is_some()
                    && !NO_LINE.contains(&said["url"].as_str().unwrap_or_default())
                    && known.terms.as_ref().is_some_and(|terms| {
                        !host_of(said["url"].as_str().unwrap_or_default())
                            .is_some_and(|host| terms.lines.contains(&host))
                    }) =>
            {
                known.cut_off(wire, session);
            }
            "Security.certificateError" => certificate(&mut known, wire, session, said),
            "Fetch.authRequired" => password(&mut known, wire, said),
            "Network.webSocketCreated" => {
                // A line leads through no pause, so one to a host nobody let is only told of.
                let to = said["url"].as_str().unwrap_or_default();
                if known.whose == Some(Whose::Own)
                    && !NO_LINE.contains(&to)
                    && let Some(host) = outside(to)
                    && !known.reaches.contains(&host)
                {
                    known.news(format!(
                        "the page wanted a line to {host}, which your own pages reach only once \
                         your person lets them: have it ask {host} for anything by fetch and they \
                         are asked"
                    ));
                }
                if let (Some(line), Some(session)) = (said["requestId"].as_str(), session) {
                    known.lines_open.insert(line.to_owned(), session.to_owned());
                }
            }
            "Network.webSocketClosed" => {
                if let Some(line) = said["requestId"].as_str() {
                    known.lines_open.remove(line);
                }
            }
            "Page.screencastFrame" => {
                let ack = said["sessionId"].clone();
                let is_filmed =
                    (known.filmed.as_ref()).is_some_and(|film| session == Some(film.of.as_str()));
                let mut had = vec![];
                match &mut known.cast {
                    Some(cast) if session == Some(cast.session.as_str()) => {
                        cast.number += 1;
                        cast.picture = said["data"].as_str().map(str::to_owned);
                        had.extend(cast.ack.take());
                        // Whoever looks has the next once they had this; a film has every one.
                        if is_filmed {
                            had.push(ack);
                        } else {
                            cast.ack = Some(ack);
                        }
                    }
                    _ => had.push(ack),
                }
                for ack in had {
                    wire.tell(
                        session,
                        "Page.screencastFrameAck",
                        json!({ "sessionId": ack }),
                    );
                }
                if let (Some(film), Some(picture)) = (&known.filmed, said["data"].as_str())
                    && session == Some(film.of.as_str())
                    && film.began.elapsed() < LONGEST_FILM
                    && picture
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
                {
                    wire.tell(
                        Some(&film.into),
                        "Runtime.evaluate",
                        json!({ "expression": format!("frame(\"{picture}\")") }),
                    );
                }
                if known.cast.is_none() {
                    return;
                }
            }
            "Tracing.tracingComplete" => {
                if let Some((_, stream)) = &mut known.traced {
                    *stream = said["stream"].as_str().map(str::to_owned);
                }
            }
            "HeapProfiler.addHeapSnapshotChunk" => {
                if let (Some(heap), Some(chunk)) = (&mut known.heap, said["chunk"].as_str()) {
                    if heap.len() + chunk.len() > LARGEST_HEAP {
                        known.heap = None;
                    } else {
                        heap.push_str(chunk);
                    }
                }
                return;
            }
            "Page.frameNavigated" => navigated(&mut known, wire, session, &said["frame"]),
            "Page.navigatedWithinDocument" => {
                let top = is_top(&known, session, &said["frameId"]);
                if let (true, Some(tab)) = (top, known.of(session)) {
                    let address = said["url"].as_str().unwrap_or_default();
                    if tab.address != address {
                        address.clone_into(&mut tab.address);
                        tab.went += 1;
                    }
                }
            }
            "Page.frameStartedLoading" | "Page.frameStartedNavigating" => {
                let stays = matches!(
                    said["navigationType"].as_str(),
                    Some("sameDocument" | "historySameDocument")
                );
                let top = is_top(&known, session, &said["frameId"]);
                if let (false, Some(tab), Some(frame)) =
                    (stays, known.of(session), said["frameId"].as_str())
                {
                    tab.loading.insert(frame.to_owned());
                    tab.coming |= top;
                }
            }
            "Page.frameStoppedLoading" | "Page.frameDetached" => {
                let frame = said["frameId"].as_str().unwrap_or_default();
                let top = is_top(&known, session, &said["frameId"]);
                if let Some(tab) = known.of(session) {
                    tab.loading.remove(frame);
                    tab.coming &= !top;
                }
                // One that goes to another process is there still.
                if event.method == "Page.frameDetached" && said["reason"] != "swap" {
                    known.frame_goes(session, frame);
                    known.hands_down(frame);
                    known.forgets_what_is_in(frame);
                    known.forgets(frame);
                }
            }
            "Page.javascriptDialogOpening" => {
                if let (Some(tab), Some(session)) = (known.of(session), session) {
                    tab.dialog = Some(Dialog {
                        kind: said["type"].as_str().unwrap_or("alert").to_owned(),
                        message: cut(&tidy(said["message"].as_str().unwrap_or_default()), 1_000),
                        session: session.to_owned(),
                        request: None,
                        asker: None,
                    });
                }
            }
            "Page.javascriptDialogClosed" => {
                if let Some(tab) = known.of(session) {
                    tab.dialog = None;
                }
            }
            "Runtime.consoleAPICalled" => {
                if let Some(tab) = known.of(session) {
                    let level = match said["type"].as_str() {
                        Some("error" | "assert") => Level::Error,
                        Some("warning") => Level::Warning,
                        _ => Level::Note,
                    };
                    let from = came_from(&said["stackTrace"]);
                    tab.log(level, &logged(&said["args"]), from, false);
                }
            }
            "Runtime.exceptionThrown" => {
                if let Some(tab) = known.of(session) {
                    let details = &said["exceptionDetails"];
                    let text = details["exception"]["description"]
                        .as_str()
                        .or_else(|| details["text"].as_str())
                        .unwrap_or("an error nothing caught");
                    // The error, and not the whole of how it was come to.
                    let text = text.lines().take(3).collect::<Vec<_>>().join(" ");
                    let from = came_from(&details["stackTrace"]);
                    tab.log(Level::Error, &text, from, false);
                }
            }
            "Log.entryAdded" => {
                let entry = &said["entry"];
                if let Some(tab) = known.of(session) {
                    let level = match entry["level"].as_str() {
                        Some("error") => Level::Error,
                        Some("warning") => Level::Warning,
                        _ => Level::Note,
                    };
                    let from = entry["url"]
                        .as_str()
                        .filter(|url| !url.is_empty())
                        .map(|url| cut(&tidy(url), 200));
                    let of_a_request = entry["source"] == "network";
                    let text = entry["text"].as_str().unwrap_or_default();
                    tab.log(level, text, from, of_a_request);
                }
            }
            "Network.requestWillBeSent" => asked(&mut known, session, said),
            "Network.responseReceived" => {
                if let Some(request) = known
                    .of(session)
                    .and_then(|tab| tab.request(&said["requestId"], session))
                {
                    let response = &said["response"];
                    request.outcome = Outcome::Answered(
                        u16::try_from(response["status"].as_u64().unwrap_or_default())
                            .unwrap_or_default(),
                        cut(&tidy(response["mimeType"].as_str().unwrap_or_default()), 60),
                    );
                    request.took = u64::try_from(request.began.elapsed().as_millis()).ok();
                    request.answered = headers(&response["headers"]);
                    let failed = !request.apart
                        && response["status"]
                            .as_u64()
                            .is_some_and(|status| status >= 400);
                    if failed && let Some(tab) = known.of(session) {
                        tab.failures += 1;
                    }
                }
            }
            "Network.loadingFailed" => {
                known.gave_up(|held| {
                    held.network.is_some() && held.network.as_deref() == said["requestId"].as_str()
                });
                let gone = |of: &Value| *of == said["requestId"];
                known.by_which.retain(|asks| !gone(&asks.said["networkId"]));
                if let Some(page) = said["requestId"].as_str()
                    && known.coming.remove(page).is_some()
                {
                    known.web_left = Some(Instant::now());
                }
                let stays: Vec<(String, u64)> = (known.later.iter())
                    .filter(|later| gone(&later.said["networkId"]))
                    .map(|later| later.page.clone())
                    .collect();
                known.gives_up_going(wire, |page| stays.contains(page));
                // It went nowhere after all, as where what it went to is a file to keep.
                known.going.retain(
                    |(_, way)| !matches!(way, Out::Asked(Some(asked)) if gone(&json!(asked))),
                );
                failed(&mut known, session, said);
            }
            "Browser.downloadWillBegin" => {
                let word = |name: &str| said[name].as_str().unwrap_or_default();
                let name = cut(&tidy(word("suggestedFilename")), 200);
                let number = known.downloads.len() + 1;
                known.news(format!(
                    "the page is giving a file, {}: save keeps it, as download-{number}",
                    oath_core::text::quoted(&name)
                ));
                let download = Download {
                    id: word("guid").to_owned(),
                    name,
                    address: cut(&tidy(word("url")), 500),
                    whole: None,
                    bytes: 0,
                };
                if known.downloads.len() < 100 {
                    known.downloads.push(download);
                }
            }
            "Browser.downloadProgress" => {
                if let Some(download) = known
                    .downloads
                    .iter_mut()
                    .find(|download| said["guid"] == download.id.as_str())
                {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let bytes = said["receivedBytes"].as_f64().unwrap_or_default() as u64;
                    download.bytes = bytes;
                    download.whole = match said["state"].as_str() {
                        Some("completed") => Some(true),
                        Some("canceled") => Some(false),
                        _ => None,
                    };
                }
            }
            _ => return,
        }
        // By which page something is asked for may be said by now, and what one would have sent given
        // up.
        if !known.by_which.is_empty() {
            known.decides(wire, false);
        }
        known.go_after(wire);
        drop(known);
        self.changed.send_replace(());
    }
}

/// Whether `frame` is the top one of a tab, `session` being the tab's own.
fn is_top(known: &Known, session: Option<&str>, frame: &Value) -> bool {
    session
        .and_then(|session| known.sessions.get(session).map(|of| (session, of)))
        .is_some_and(|(session, of)| {
            frame == of.frame.as_str() && known.tabs.iter().any(|tab| tab.session == session)
        })
}

/// A page about to go somewhere: let go where nobody has to be asked, held where a step led
/// there, and stopped where it goes by itself, so that no page can have its person asked
/// anything.
fn paused(known: &mut Known, wire: &Wire, session: Option<&str>, said: &Value) {
    paused_by(known, wire, session, said, (None, false));
}

/// The same of what was waited with `since` then, to be decided `now` whichever page asks for it,
/// though the browser has yet to say.
fn paused_by(
    known: &mut Known,
    wire: &Wire,
    session: Option<&str>,
    said: &Value,
    (since, now): (Option<Instant>, bool),
) {
    let Some(request) = said["requestId"].as_str() else {
        return;
    };
    let frame = said["frameId"].as_str().unwrap_or_default();
    if (known.blank.as_ref())
        .is_some_and(|(blank, target)| session == Some(blank.as_str()) || frame == target)
    {
        crate::keeps::with_nothing(wire, session, &said["requestId"]);
        return;
    }
    // Whose it is, where that is a page's, a frame's or a worker's that is known.
    let of = known.framed.get(frame).cloned();
    let of = of.as_deref();
    let address = said["request"]["url"].as_str().unwrap_or_default();
    let is_the_page = said["resourceType"] == "Document" && is_top(known, of, &said["frameId"]);
    if let (true, Some(tab)) = (is_the_page, known.of(of).map(|tab| tab.name.clone())) {
        known.page_asked.insert(tab, address.to_owned());
    }
    if is_the_page {
        known.turns(wire, of);
        let in_the_tab = known
            .page_of(of)
            .is_some_and(|page| known.departs == Some(page));
        // A request says nothing of what follows the `#`.
        let to = known.goes_to.as_deref().and_then(|to| to.split('#').next());
        if in_the_tab && to == address.split('#').next() {
            known.came_of = said["networkId"].as_str().map(str::to_owned);
        }
    }
    let is_a_file = crate::address::file_of(address).is_some() && known.project.is_some();
    if is_the_page
        && (is_a_file || known.is_its_own() && !known.is_asked_about(address))
        && known.waits_to_go(of, said)
    {
        return;
    }
    let is_shown = || match known.is_its_own() && (since.is_some() || known.is_to_be_shown(said)) {
        true => known.by_whom(said) == By::Own,
        false => known.behind(frame).is_none(),
    };
    if let (Some(path), Some(project)) = (crate::address::file_of(address), &known.project)
        && is_shown()
    {
        give(project, wire, said, path);
        if is_the_page {
            known.is_going(of, Out::by(said));
        }
        return;
    }
    if known.is_its_own() {
        let waits = |since: Option<Instant>| Asking {
            session: session.map(str::to_owned),
            said: said.clone(),
            since: since.unwrap_or_else(Instant::now),
        };
        if !of_its_own(known, wire, of, said, since.is_some()) {
            let waits = waits(since);
            if waits.is_late() || known.by_which.len() >= KEPT {
                not_let_here(known, wire, NOBODY, said);
            } else {
                known.by_which.push(waits);
            }
        }
        return;
    }
    if said["resourceType"] == "Document"
        && !is_the_page
        && known.is_beside_a_machine()
        && !known.may_go(address)
    {
        stop(wire, request);
        let host = host_of(address).unwrap_or_default();
        if known.unreported.insert(host.clone()) {
            known.news(format!(
                "a page of {host} within this one was left out: beside a machine of your person's \
                 network no page of the web is opened"
            ));
        }
        return;
    }
    // Only a page's own going is anybody's to say of.
    let goes = !is_the_page
        || known.may_go(address) && (known.is_the_sites(address) || known.is_on_the_way(said));
    // Where its person is signed in, what is no reading is a change to be let, whoever it is
    // sent to: a site's own service may have another name.
    let method = said["request"]["method"].as_str().unwrap_or("GET");
    let changes = goes && known.terms.is_some() && !matches!(method, "GET" | "HEAD" | "OPTIONS");
    let from = match known.sender(of, said) {
        None if changes && !now => {
            known.by_which.push(Asking {
                session: session.map(str::to_owned),
                said: said.clone(),
                since: since.unwrap_or_else(Instant::now),
            });
            return;
        }
        None => Sender {
            session: of,
            frame,
            is_of_before: true,
            is_gone: None,
        },
        Some(from) => from,
    };
    let changes = changes
        && (known.as_them().is_some() || known.waits(&from, address, &said["resourceType"]));
    if changes {
        // What a page reports as it is left is answered to nobody, and nothing misses it.
        let tab = known.of(of).map(|tab| tab.name.clone());
        let let_go =
            (known.terms.as_ref()).is_some_and(|terms| terms.lets(address, tab.as_deref()));
        if said["resourceType"] == "Ping" && !let_go {
            stop(wire, request);
            let host = host_of(address).unwrap_or_default();
            if known.unreported.insert(host.clone()) {
                known.news(format!(
                    "what the page reports to {host} by itself is not sent; a page that waits for \
                     it to have been does not say so"
                ));
            }
            return;
        }
        // Nobody could have it said in time what a frame that is gone sent as it went.
        if of.is_none() && known.is_gone(frame) && !let_go {
            stop(wire, request);
            let place = cut(
                &tidy(address.split(['?', '#']).next().unwrap_or_default()),
                300,
            );
            known.news(format!(
                "a page would send {method} {place} as it went, and it was not"
            ));
            return;
        }
        // One that goes as it was let to by itself does so once what waits was said of too.
        if is_the_page && let_go && !known.working && known.waits_to_go(of, said) {
            return;
        }
        let (mut fields, bytes) = crate::sent::of(&said["request"]);
        // What follows the path is sent too, and may be all that says what is done.
        fields.splice(0..0, crate::sent::of_an_address(address));
        let change = Held {
            request: Some(request.to_owned()),
            session: of.map(str::to_owned),
            network: said["networkId"].as_str().map(str::to_owned),
            leaves: said["resourceType"] == "Document",
            whole: is_the_page,
            page: from.is_gone,
            asked: false,
            told: false,
            method: method.to_owned(),
            address: address.to_owned(),
            fields,
            bytes,
        };
        known.change(wire, change);
        return;
    }
    if is_the_page && known.waits_to_go(of, said) {
        return;
    }
    if goes {
        go_on(wire, request);
        if is_the_page {
            known.is_going(of, Out::by(said));
        }
        return;
    }
    let tab = known.of(of).map(|tab| tab.name.clone());
    let somebody_asks = known.working || known.hands.is_some();
    if let (true, false, Some(tab)) = (somebody_asks, known.is_held(), tab) {
        known.leaving = Some(Leaving {
            request: request.to_owned(),
            network: said["networkId"].as_str().map(str::to_owned),
            tab,
            address: address.to_owned(),
        });
    } else {
        stop(wire, request);
        let address = cut(&known.told_as(&tidy(address)), 300);
        known.news(format!(
            "the page wanted to go to {address} by itself, and was stopped; navigate there if \
             it is wanted"
        ));
    }
}

/// By whose page something is asked for.
#[derive(Debug, PartialEq, Eq)]
enum By {
    /// The agent's own.
    Own,
    /// One of the web, its host.
    Web(String),
    /// The browser has yet to say.
    Unsaid,
}

/// What asks for something.
struct Sender<'a> {
    session: Option<&'a str>,
    /// The frame it is in, by the browser's name for it.
    frame: &'a str,
    /// Whether it is, or may be, of the page before the one there now, on which something was done.
    is_of_before: bool,
    /// That page, where it is: its address, its tab and the which of that's it was.
    is_gone: Option<(String, String, u64)>,
}

impl Out {
    /// Of a page left by what the browser `said` it asks for.
    fn by(said: &Value) -> Self {
        Self::Asked(said["networkId"].as_str().map(str::to_owned))
    }
}

impl Known {
    /// Which page of the tab `session` is of asks for what the browser `said`: a page that was just
    /// left sends what is heard of once the next is there. None where the browser has yet to say.
    fn sender<'a>(&mut self, session: Option<&'a str>, said: &'a Value) -> Option<Sender<'a>> {
        let mut from = Sender {
            session,
            frame: said["frameId"].as_str().unwrap_or_default(),
            is_of_before: false,
            is_gone: None,
        };
        let is_top = is_top(self, session, &said["frameId"]);
        let Some(tab) = self.of(session) else {
            return Some(from);
        };
        // The page itself goes by a name of its own.
        if !is_top
            || said["resourceType"] == "Document"
            || !tab.before_acted
            || tab.turned.elapsed() > LATE
        {
            return Some(from);
        }
        // What is sent in the very moment has no name among what a page asks for.
        if !said["networkId"].is_null() {
            let here = tab.document.clone();
            if tab.request(&said["networkId"], session)?.of == here {
                return Some(from);
            }
        }
        from.is_of_before = true;
        from.is_gone = Some((
            tab.before.clone(),
            tab.name.clone(),
            tab.documents.saturating_sub(1),
        ));
        Some(from)
    }

    /// Decide what waited for the browser to say by which page it is asked for, of what it said by
    /// now; and all of it where a step `begins`, as though each were of the page before.
    pub(crate) fn decides(&mut self, wire: &Wire, begins: bool) {
        for asks in std::mem::take(&mut self.by_which) {
            let session = asks.session.as_deref();
            paused_by(self, wire, session, &asks.said, (Some(asks.since), begins));
        }
    }

    /// Whether the agent's own page going to `address` is itself to be asked about, and so with all
    /// else it would ask for.
    fn is_asked_about(&self, address: &str) -> bool {
        outside(address)
            .is_some_and(|host| !(self.reaches.contains(&host) || self.refused.contains_key(&host)))
    }
}

/// Let what `request` asks for be asked.
fn go_on(wire: &Wire, request: &str) {
    wire.tell(
        None,
        "Fetch.continueRequest",
        json!({ "requestId": request }),
    );
}

/// The same as a page says it, that of an address in brackets.
fn named_of(host: &str) -> &str {
    match host.find(']') {
        Some(at) => &host[..=at],
        None => host.split(':').next().unwrap_or(host),
    }
}

/// `host` without its port.
pub(crate) fn name_of(host: &str) -> &str {
    match host.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((numbers, _)) => numbers,
        None => host.split(':').next().unwrap_or(host),
    }
}

/// `address` in its own letters, and with nothing of a sign-in in it where its person is signed in.
pub(crate) fn told_as(address: &str, signed_in: bool) -> String {
    if signed_in {
        crate::seen::readable(&crate::sent::plainly(address))
    } else {
        crate::seen::readable(address)
    }
}

/// Whether `host` is a machine of its person's own network.
fn is_near(host: &str) -> bool {
    let name = name_of(host);
    !crate::address::is_this_computer(name) && oath_core::address::is_named_on_own_network(name)
}

/// Whether `host` is this computer's, by any of its names.
fn is_here(host: &str) -> bool {
    crate::address::is_this_computer(name_of(host))
}

/// The host of `address` where it is not this computer's.
fn outside(address: &str) -> Option<String> {
    host_of(address).filter(|host| !is_here(host))
}

/// The hosts what the browser `said` is asked for says it is asked from. No page can have another's
/// address stand there, though it may have none stand.
fn names(said: &Value) -> impl Iterator<Item = String> {
    (said["request"]["headers"].as_object().into_iter().flatten())
        .filter(|(name, _)| {
            name.eq_ignore_ascii_case("Referer") || name.eq_ignore_ascii_case("Origin")
        })
        .filter_map(|(_, address)| host_of(address.as_str()?))
}

/// Have what the browser `said` a page of `from` asks this computer for not be asked.
fn not_let_here(known: &mut Known, wire: &Wire, from: &str, said: &Value) {
    if let Some(request) = said["requestId"].as_str() {
        stop(wire, request);
    }
    let address = said["request"]["url"].as_str().unwrap_or_default();
    let address = cut(&known.told_as(&tidy(address)), 200);
    known.news(if from == NOBODY {
        format!(
            "{address} was asked for and not let: a page of the web is about, which is let ask this \
             computer for nothing, and the browser does not say that one of your own pages asked"
        )
    } else {
        format!(
            "a page of {from} asked for {address}, and no page of the web is let ask this computer \
             for anything"
        )
    });
}

/// What a page of the agent's own browser asks for: answered here where that was prepared, let go to
/// this computer and to where somebody let it, and held anywhere else until somebody says. Whether it
/// was decided: not where the browser has yet to say by whose page it is asked, which is asked
/// `again` once it may have.
fn of_its_own(
    known: &mut Known,
    wire: &Wire,
    session: Option<&str>,
    said: &Value,
    again: bool,
) -> bool {
    let request = said["requestId"].as_str().unwrap_or_default();
    let is_the_page =
        said["resourceType"] == "Document" && is_top(known, session, &said["frameId"]);
    let address = said["request"]["url"].as_str().unwrap_or_default();
    let method = said["request"]["method"].as_str().unwrap_or("GET");
    let prepared = known.of(session).map(|tab| tab.prepared.clone());
    let answer = (prepared.iter())
        .flat_map(|prepared| &prepared.answers)
        .find(|answer| answer.is_for(method, address));
    if let Some(answer) = answer {
        instead(wire, request, answer.clone());
        if is_the_page {
            known.is_going(session, Out::by(said));
        }
        return true;
    }
    let frame = said["frameId"].as_str().unwrap_or_default();
    let host = outside(address);
    // One sent on by whom it went to is of theirs, whoever asked first.
    let mut from = known.sent_to.sent_on_by(said);
    if host.as_deref().is_none_or(is_near) && (again || known.is_to_be_shown(said)) {
        match known.by_whom(said) {
            By::Own => {}
            By::Web(host) => from = Some(host),
            By::Unsaid => return false,
        }
    }
    if let (true, Some(page)) = (
        said["resourceType"] == "Document",
        said["networkId"].as_str().or(said["requestId"].as_str()),
    ) {
        known.is_coming(page, frame, host.as_deref());
    }
    let Some(host) = host else {
        // A page of the web that was let in reaches nothing here but by leading back: whole, or in
        // the frame a page of the agent's own has it in, as a sign-in comes back.
        let leads_back = said["resourceType"] == "Document"
            && (is_top(known, session, &said["frameId"])
                || method == "GET"
                    && (known.inside.get(frame))
                        .is_some_and(|in_it| known.behind(in_it).is_none()));
        if let Some(from) = from
            && !leads_back
        {
            not_let_here(known, wire, &from, said);
            return true;
        }
        known.sent_to.goes(request, None);
        let mut goes = json!({ "requestId": request });
        if let Some(more) = prepared.filter(|with| !with.headers.is_empty()) {
            let mut headers = headers(&said["request"]["headers"]);
            headers.retain(|(name, _)| {
                (more.headers.keys()).all(|other| !other.eq_ignore_ascii_case(name))
            });
            headers.extend(more.headers);
            let written = |(name, value)| json!({ "name": name, "value": value });
            goes["headers"] = headers.into_iter().map(written).collect();
        }
        wire.tell(None, "Fetch.continueRequest", goes);
        if is_the_page {
            known.is_going(session, Out::by(said));
        }
        return true;
    };
    // A machine of its person's own network is for the agent's own pages to be let ask, and for no
    // page of the web beside them.
    if is_near(&host)
        && let Some(from) = from
        && name_of(&from) != name_of(&host)
    {
        stop(wire, request);
        if known.unreported.insert(host.clone()) {
            known.news(format!(
                "a page of {from} asked {host} for something and was not let: a machine of your \
                 person's network is for your own pages alone to be let ask"
            ));
        }
        return true;
    }
    known.sent_to.goes(request, Some(&host));
    if known.reaches.contains(&host) {
        go_on(wire, request);
        if is_the_page {
            known.is_going(session, Out::by(said));
        }
        return true;
    }
    if known.refused.contains_key(&host) {
        stop(wire, request);
        if said["resourceType"] == "Document" {
            let address = cut(&tidy(address), 300);
            known.news(format!(
                "the page wanted to go to {address}, where it was not let, and was stopped"
            ));
        }
        return true;
    }
    // Whom a page was let ask it may ask as it goes, so that by which is asked is only told.
    let page = known.sender(session, said).and_then(|from| from.is_gone);
    known.change(
        wire,
        Held {
            request: Some(request.to_owned()),
            session: session.map(str::to_owned),
            network: said["networkId"].as_str().map(str::to_owned),
            leaves: said["resourceType"] == "Document",
            whole: is_the_page,
            page,
            asked: false,
            told: false,
            method: method.to_owned(),
            address: address.to_owned(),
            fields: Vec::new(),
            bytes: None,
        },
    );
    true
}

/// Give `answer` in a server's place, once it is time for it.
fn instead(wire: &Wire, request: &str, answer: Answer) {
    use base64::Engine as _;
    let (wire, request) = (wire.clone(), request.to_owned());
    tokio::spawn(async move {
        if let Some(after) = answer.after_ms {
            tokio::time::sleep(std::time::Duration::from_millis(u64::from(after))).await;
        }
        if answer.fails {
            wire.tell(
                None,
                "Fetch.failRequest",
                json!({ "requestId": request, "errorReason": "ConnectionReset" }),
            );
            return;
        }
        let (kind, body) = match answer.body {
            None => (None, String::new()),
            Some(Value::String(words)) => (Some("text/plain; charset=utf-8"), words),
            Some(value) => (Some("application/json"), value.to_string()),
        };
        let says = |name: &str| (answer.headers.keys()).any(|of| of.eq_ignore_ascii_case(name));
        let mut headers: Vec<(String, String)> = Vec::new();
        if let (Some(kind), false) = (kind, says("content-type")) {
            headers.push(("Content-Type".to_owned(), kind.to_owned()));
        }
        // As the page asked it of one server or another, it may read what it is given.
        if !says("access-control-allow-origin") {
            headers.push(("Access-Control-Allow-Origin".to_owned(), "*".to_owned()));
        }
        headers.extend(answer.headers);
        let written = |(name, value)| json!({ "name": name, "value": value });
        wire.tell(
            None,
            "Fetch.fulfillRequest",
            json!({ "requestId": request, "responseCode": answer.status.unwrap_or(200),
                    "responseHeaders": headers.into_iter().map(written).collect::<Vec<_>>(),
                    "body": base64::engine::general_purpose::STANDARD.encode(body) }),
        );
    });
}

/// The headers in `said`, each its name and what it says.
fn headers(said: &Value) -> Vec<(String, String)> {
    let of = |(name, value): (&String, &Value)| {
        Some((cut(&tidy(name), 100), cut(&tidy(value.as_str()?), 1_000)))
    };
    (said.as_object().into_iter().flatten())
        .filter_map(of)
        .take(100)
        .collect()
}

/// A certificate that was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Untrusted {
    /// Whose, with its port.
    pub host: String,
    /// What is wrong with it.
    pub why: String,
    /// The tab whose page was to be opened there, where it was no part of one.
    pub page_of: Option<String>,
}

/// A certificate nobody vouches for: taken from the agent's own servers, which make their own, and
/// from those somebody trusted, and from no other.
fn certificate(known: &mut Known, wire: &Wire, session: Option<&str>, said: &Value) {
    let address = said["requestURL"].as_str().unwrap_or_default();
    let host = host_of(address).unwrap_or_default();
    let taken = known.trusted.contains(&host) || known.whose == Some(Whose::Own) && is_here(&host);
    if !taken {
        let why = cut(&tidy(said["errorType"].as_str().unwrap_or_default()), 60);
        let tab = known.of(session).map(|tab| tab.name.clone());
        let page_of =
            tab.filter(|tab| known.page_asked.get(tab).map(String::as_str) == Some(address));
        known.untrusted = Some(Untrusted { host, why, page_of });
    }
    wire.tell(
        session,
        "Security.handleCertificateError",
        json!({ "eventId": said["eventId"],
                "action": if taken { "continue" } else { "cancel" } }),
    );
}

/// A server asks for a name and a password: those the agent opened its own by are given once, and
/// else the page waits for its person, whose they are.
fn password(known: &mut Known, wire: &Wire, said: &Value) {
    let frame = said["frameId"].as_str().unwrap_or_default();
    let of = known.framed.get(frame).cloned();
    let session = of.as_deref();
    let asks = &said["authChallenge"];
    let answer = |answer: Value| {
        wire.tell(
            None,
            "Fetch.continueWithAuth",
            json!({ "requestId": said["requestId"], "authChallengeResponse": answer }),
        );
    };
    // The gateway asks for none, and says so itself.
    if asks["source"] == "Proxy" {
        answer(json!({ "response": "Default" }));
        return;
    }
    let origin = asks["origin"].as_str().unwrap_or_default().to_owned();
    if known.whose == Some(Whose::Own) {
        let given = known.passwords.get(&origin).cloned();
        match given {
            Some((name, password)) if known.tried.insert(origin.clone()) => {
                answer(json!({ "response": "ProvideCredentials", "username": name,
                               "password": password }));
            }
            given => {
                known.news(format!(
                    "{origin} asks for a name and a password{}: open it as \
                     http://name:password@localhost",
                    if given.is_some() {
                        ", and those it was given are not they"
                    } else {
                        ""
                    }
                ));
                answer(json!({ "response": "CancelAuth" }));
            }
        }
        return;
    }
    let request = said["requestId"].as_str().map(str::to_owned);
    let is_the_page = said["resourceType"] == "Document";
    match (known.of(session), session) {
        (Some(tab), Some(session)) if is_the_page && tab.dialog.is_none() => {
            tab.dialog = Some(Dialog {
                kind: "password".to_owned(),
                message: format!("{origin} asks for a name and a password"),
                session: session.to_owned(),
                request,
                asker: host_of(&origin),
            });
        }
        // A part of a page that asks for one is had without.
        _ => answer(json!({ "response": "CancelAuth" })),
    }
}

/// Answer what a page asks of the project with the file at `path`.
fn give(project: &std::sync::Arc<dyn Project>, wire: &Wire, said: &Value, path: String) {
    use base64::Engine as _;
    let request = said["requestId"].clone();
    let wire = wire.clone();
    let part = said["request"]["headers"]
        .as_object()
        .and_then(|headers| {
            headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("range"))
        })
        .and_then(|(_, range)| range.as_str().map(str::to_owned));
    let path = if path.is_empty() || path.ends_with('/') {
        format!("{path}index.html")
    } else {
        path
    };
    let had = project.file(path.clone());
    tokio::spawn(async move {
        let (code, kind, bytes, more) = match had.await {
            Ok(bytes) => {
                let whole = bytes.len();
                match part.as_deref().and_then(|part| ranged(part, whole)) {
                    Some((from, to)) => (
                        206,
                        media_type(&path),
                        bytes[from..=to].to_vec(),
                        Some(format!("bytes {from}-{to}/{whole}")),
                    ),
                    None => (200, media_type(&path), bytes, None),
                }
            }
            Err(NoFile::None) => (
                404,
                "text/plain; charset=utf-8",
                format!("the project has no file {path}").into_bytes(),
                None,
            ),
            Err(NoFile::Kept(why)) => (403, "text/plain; charset=utf-8", why.into_bytes(), None),
        };
        let mut headers = vec![
            json!({ "name": "Content-Type", "value": kind }),
            json!({ "name": "Cache-Control", "value": "no-store" }),
            json!({ "name": "Accept-Ranges", "value": "bytes" }),
        ];
        headers.extend(more.map(|range| json!({ "name": "Content-Range", "value": range })));
        wire.tell(
            None,
            "Fetch.fulfillRequest",
            json!({ "requestId": request, "responseCode": code, "responseHeaders": headers,
                    "body": base64::engine::general_purpose::STANDARD.encode(bytes) }),
        );
    });
}

/// The first and the last byte `asked` names, `bytes=0-99`, of `whole`.
fn ranged(asked: &str, whole: usize) -> Option<(usize, usize)> {
    let (from, to) = asked.strip_prefix("bytes=")?.split_once('-')?;
    let last = whole.checked_sub(1)?;
    let (from, to) = match (from.parse::<usize>(), to.parse::<usize>()) {
        (Ok(from), Ok(to)) => (from, to.min(last)),
        (Ok(from), Err(_)) if to.is_empty() => (from, last),
        (Err(_), Ok(of_the_end)) if from.is_empty() => (whole.saturating_sub(of_the_end), last),
        _ => return None,
    };
    (from <= to).then_some((from, to))
}

/// What a file is, told by its name as a server of pages tells it.
fn media_type(path: &str) -> &'static str {
    let ending = path.rsplit('.').next().unwrap_or_default().to_lowercase();
    match ending.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "xml" => "text/xml; charset=utf-8",
        "txt" | "md" | "csv" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Stop what `request` asks for. A page that is stopped stays where it was.
pub(crate) fn stop(wire: &Wire, request: &str) {
    wire.tell(
        None,
        "Fetch.failRequest",
        json!({ "requestId": request, "errorReason": "Aborted" }),
    );
}

/// A page, a frame of another process or a worker there is now, held until it is let run: what
/// is listened for in it is asked for first.
fn attached(known: &mut Known, wire: &Wire, parent: Option<&str>, said: &Value) {
    let (Some(session), info) = (said["sessionId"].as_str(), &said["targetInfo"]) else {
        return;
    };
    let target = info["targetId"].as_str().unwrap_or_default();
    let tell = |method: &str, params: Value| wire.tell(Some(session), method, params);
    let whose = known.whose;
    let listen = || {
        if whose.is_some() {
            tell("Security.enable", json!({}));
            tell(
                "Security.setOverrideCertificateErrors",
                json!({ "override": true }),
            );
        }
        tell("Runtime.enable", json!({}));
        tell("Network.enable", json!({ "maxPostDataSize": 0 }));
        // What is inside it: frames of other sites, and workers.
        tell(
            "Target.setAutoAttach",
            json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
        );
    };
    let holds = |known: &Known, is_a_page: bool| {
        if known.whose == Some(Whose::Own) {
            // Who made it, where it does not say itself.
            let maker = match known.behind(target) {
                Some(host) if host == NOBODY => "",
                Some(host) => named_of(host),
                None => "localhost",
            };
            guard_lines(wire, session, maker, is_a_page);
        }
        if let Some(terms) = &known.terms {
            if terms.site.is_some() {
                hold_lines(wire, session, terms, is_a_page);
            }
            if is_a_page {
                hear_it_left(wire, session);
            }
        }
    };
    known.framed.insert(target.to_owned(), session.to_owned());
    match info["type"].as_str() {
        Some("page")
            if !known.begun
                || info["url"]
                    .as_str()
                    .is_some_and(|url| url.starts_with("chrome:")) =>
        {
            known.before.push(target.to_owned());
        }
        // The host's own, which nobody is told of.
        Some("page") if known.hiding == Some(Hidden::Blank) && !info["openerId"].is_string() => {
            known.hiding = None;
            // Where nothing is held for the whole browser, this is by itself.
            if known.whose.is_none() {
                tell(
                    "Fetch.enable",
                    json!({ "patterns": [{ "urlPattern": "*" }] }),
                );
            }
            known.blank = Some((session.to_owned(), target.to_owned()));
        }
        Some("page") if known.hiding.is_some() && !info["openerId"].is_string() => {
            known.hiding = None;
            known.filmed = Some(Film {
                into: session.to_owned(),
                target: target.to_owned(),
                of: String::new(),
                began: Instant::now(),
            });
        }
        Some("page") => {
            known.opened += 1;
            let called = known.whose.map_or("tab", Whose::tabs);
            let name = format!("{called}-{}", known.opened);
            if known.tabs.len() >= MOST_TABS {
                known.news("a page opened one tab too many, which was closed".to_owned());
                wire.tell(None, "Target.closeTarget", json!({ "targetId": target }));
                return;
            }
            // One a page opened is told of, and gone to only when it is asked for.
            if let Some(opener) = info["openerId"].as_str() {
                known.news(format!("the page opened {name}"));
                let by = info["openerFrameId"].as_str().unwrap_or(opener);
                // Told of as another page is on its way there, it may be that one's.
                let coming = known.comes_into(by).cloned();
                known.inside.insert(target.to_owned(), by.to_owned());
                if known.is_its_own() {
                    (known.frames).extend(coming.map(|host| (target.to_owned(), host)));
                }
            }
            known.sessions.insert(
                session.to_owned(),
                Attached {
                    tab: name.clone(),
                    frame: target.to_owned(),
                    parent: None,
                    works: false,
                },
            );
            // Another person's, or one opened from another person's.
            let whose = info["browserContextId"].as_str().unwrap_or_default();
            let context = (known.contexts.iter())
                .find(|(context, _)| context == whose)
                .cloned();
            known.tabs.push(Tab {
                name: name.clone(),
                target: target.to_owned(),
                session: session.to_owned(),
                address: info["url"].as_str().unwrap_or_default().to_owned(),
                title: tidy(info["title"].as_str().unwrap_or_default()),
                loading: HashSet::new(),
                references: References::default(),
                log: VecDeque::new(),
                logged: 0,
                log_read: 0,
                log_told: 0,
                asked: VecDeque::new(),
                errors: 0,
                failures: 0,
                dialog: None,
                broke: None,
                went: 0,
                documents: 0,
                before: String::new(),
                before_acted: false,
                turned: Instant::now(),
                document: String::new(),
                coming: false,
                view: VIEW,
                in_front: false,
                chooser: None,
                scale: 1.0,
                pictured_at: Some(1.0),
                context,
                prepared: Prepared::default(),
                scripts: Vec::new(),
                shown: HashSet::new(),
            });
            // One a scripted page opened, or could, is in its reach.
            if !known.scripted.is_empty() {
                known.scripted.insert(name.clone());
            }
            // What was done on the page that opened it was done to have it open this.
            if known.was_acted_on(&name) {
                known.acted.insert(name.clone(), 0);
            }
            known.here.get_or_insert(name);
            tell("Page.enable", json!({}));
            tell(
                "Page.setInterceptFileChooserDialog",
                json!({ "enabled": true }),
            );
            tell("Log.enable", json!({}));
            tell(
                "Emulation.setDeviceMetricsOverride",
                json!({ "width": VIEW.0, "height": VIEW.1, "deviceScaleFactor": 1,
                        "mobile": false }),
            );
            holds(known, true);
            listen();
        }
        Some("iframe") => {
            if let Some(tab) = parent
                .and_then(|parent| known.sessions.get(parent))
                .map(|of| of.tab.clone())
            {
                known.sessions.insert(
                    session.to_owned(),
                    Attached {
                        tab,
                        frame: target.to_owned(),
                        parent: parent.map(str::to_owned),
                        works: false,
                    },
                );
                tell("Page.enable", json!({}));
                tell("Log.enable", json!({}));
                tell(
                    "Page.setInterceptFileChooserDialog",
                    json!({ "enabled": true }),
                );
                holds(known, true);
                if let Some(script) =
                    (known.of(Some(session))).and_then(|tab| tab.prepared.script.clone())
                {
                    tell(
                        "Page.addScriptToEvaluateOnNewDocument",
                        json!({ "source": script, "runImmediately": true }),
                    );
                }
                listen();
            }
        }
        Some("worker" | "shared_worker" | "service_worker") => {
            (known.workers).insert(session.to_owned(), target.to_owned());
            // What it asks for and logs is its page's, where it is known which that is.
            if let Some(tab) = parent
                .and_then(|parent| known.sessions.get(parent))
                .map(|of| of.tab.clone())
            {
                known.sessions.insert(
                    session.to_owned(),
                    Attached {
                        tab,
                        frame: target.to_owned(),
                        parent: parent.map(str::to_owned),
                        works: true,
                    },
                );
            }
            // Whose it is, by its own address or by who made it: one several pages share is made by
            // none of them that is told of.
            let url = info["url"].as_str().unwrap_or_default();
            let made_by =
                (parent.and_then(|parent| known.sessions.get(parent))).map(|of| of.frame.clone());
            match (host_of(url.strip_prefix("blob:").unwrap_or(url)), made_by) {
                (Some(host), _) if is_here(&host) => {
                    known.here_too.insert(target.to_owned());
                }
                (Some(host), _) => {
                    known.frames.insert(target.to_owned(), host);
                }
                // What the agent loaded into its browser is its own.
                (None, _) if url.starts_with("chrome-extension:") => {
                    known.here_too.insert(target.to_owned());
                }
                (None, Some(page)) => {
                    // Told of as another page is on its way there, it may be that one's.
                    let coming = known.comes_into(&page).cloned();
                    known.inside.insert(target.to_owned(), page);
                    known
                        .frames
                        .extend(coming.map(|host| (target.to_owned(), host)));
                }
                (None, None) => {
                    known.frames.insert(target.to_owned(), NOBODY.to_owned());
                }
            }
            holds(known, false);
            listen();
        }
        _ => {}
    }
    tell("Runtime.runIfWaitingForDebugger", json!({}));
}

fn detached(known: &mut Known, wire: &Wire, said: &Value) {
    let Some(session) = said["sessionId"].as_str() else {
        return;
    };
    // What a tab that is gone would send is sent by nobody.
    for held in &known.changing {
        if held.session.as_deref() == Some(session) {
            held.fail(wire);
        }
    }
    let unasked: Vec<Held> = (known.changing.iter())
        .filter(|held| held.session.as_deref() == Some(session) && !held.asked)
        .cloned()
        .collect();
    known.was_not_sent(unasked.iter(), "as it went");
    known.gave_up(|held| held.session.as_deref() == Some(session));
    let frames: Vec<String> = (known.framed.iter())
        .filter(|(_, of)| *of == session)
        .map(|(frame, _)| frame.clone())
        .collect();
    for frame in frames {
        known.frame_goes(Some(session), &frame);
    }
    // A frame that had a session of its own may be there still, in its page's.
    let worker = known.workers.remove(session);
    let worker = worker.filter(|one| !known.workers.values().any(|other| other == one));
    let tab = known.tabs.iter().find(|tab| tab.session == session);
    if let Some(frame) = worker.or_else(|| tab.map(|tab| tab.target.clone())) {
        known.hands_down(&frame);
        known.forgets_what_is_in(&frame);
        known.forgets(&frame);
    }
    known.framed.retain(|_, of| of != session);
    if known
        .filmed
        .as_ref()
        .is_some_and(|film| film.into == session)
    {
        known.filmed = None;
    }
    let Some(of) = known.sessions.remove(session) else {
        return;
    };
    if let Some(at) = known.tabs.iter().position(|tab| tab.session == session) {
        // What was done there was done to those it opened too.
        let name = known.tabs[at].name.clone();
        if known.was_acted_on(&name) {
            let opened: Vec<(String, u64)> = (known.tabs.iter())
                .filter(|tab| known.opener_of(&tab.name) == Some(name.as_str()))
                .map(|tab| (tab.name.clone(), tab.documents))
                .collect();
            known.acted.extend(opened);
        }
        known.page_asked.remove(&name);
        let gone = known.tabs.remove(at);
        known.scripted.remove(&gone.name);
        known.sessions.retain(|_, of| of.tab != gone.name);
        known.acted.remove(&gone.name);
        known.broke(wire, &gone.name);
        // Its page is none any more, and is judged by its frame.
        known.decides(wire, true);
        if (known.leaving.as_ref()).is_some_and(|leaving| leaving.tab == gone.name)
            && let Some(leaving) = known.leaving.take()
        {
            stop(wire, &leaving.request);
        }
        if known.here.as_deref() == Some(gone.name.as_str()) {
            known.here = known.tabs.last().map(|tab| tab.name.clone());
        }
    } else if let Some(tab) = known.tabs.iter_mut().find(|tab| tab.name == of.tab) {
        tab.references.forget(Some(session));
        tab.loading.remove(&of.frame);
    }
}

fn navigated(known: &mut Known, wire: &Wire, session: Option<&str>, frame: &Value) {
    let top = is_top(known, session, &frame["id"]);
    if let (Some(id), Some(session)) = (frame["id"].as_str(), session) {
        known.framed.insert(id.to_owned(), session.to_owned());
        if let Some(parent) = frame["parentId"].as_str() {
            known.inside.insert(id.to_owned(), parent.to_owned());
        }
        // One made of a page's own words has whose they are in its address.
        let url = frame["url"].as_str().unwrap_or_default();
        let host = host_of(url.strip_prefix("blob:").unwrap_or(url));
        let page = frame["loaderId"].as_str().unwrap_or_default();
        let coming = known.coming.remove(page).is_some();
        let is_its_own = known.is_its_own();
        known.hands_down(id);
        known.forgets_what_is_in(id);
        // One with no address is of whoever had it go there, which is not said: the page that was
        // there, or whoever it is in. Words of its own are given it by that alone.
        let inherits = || {
            let there = known.frames.get(id).filter(|_| url != "about:srcdoc");
            there.or_else(|| known.comes_into(id)).cloned()
        };
        let whose = (host.clone()).or_else(|| is_its_own.then(inherits).flatten());
        known.here_too.remove(id);
        match whose {
            Some(host) if is_here(&host) => {
                known.is_of(id, None);
                known.here_too.insert(id.to_owned());
            }
            whose => known.is_of(id, whose),
        }
        if coming {
            known.web_left = Some(Instant::now());
        }
        let nobodys = || (host.is_none() && top && known.is_the_web_about()).then(|| NOBODY.into());
        let whose = known.behind(id).cloned().or_else(nobodys);
        known.pages.is(page, whose);
        known
            .origins
            .extend(origin_of(frame["url"].as_str().unwrap_or_default()));
    }
    if known.as_them().is_some() || known.hands.is_some() {
        let address = frame["url"].as_str().unwrap_or_default();
        known.went_by.extend(crate::window::address_of(address));
    }
    if top
        && let Some(tab) = known
            .of(session)
            .map(|tab| (tab.name.clone(), tab.documents))
    {
        // What the page that is left would have sent is sent by nobody.
        let left = |held: &Held| {
            let of = held.page.as_ref().map(|(_, name, which)| (name, *which));
            of.is_some_and(|(name, which)| *name == tab.0 && which <= tab.1)
        };
        for held in known.changing.iter().filter(|held| left(held)) {
            held.fail(wire);
        }
        let unasked: Vec<Held> = (known.changing.iter())
            .filter(|held| left(held) && !held.asked)
            .cloned()
            .collect();
        known.was_not_sent(unasked.iter(), "as it was left");
        known.gave_up(left);
        let was = |page: &(String, u64)| page.0 == tab.0 && page.1 <= tab.1;
        known.gives_up_going(wire, was);
        known.going.retain(|(page, _)| !was(page));
    }
    let was_acted_on = (known.page_of(session)).is_some_and(|(tab, _)| known.was_acted_on(&tab));
    let Some(tab) = known.of(session) else { return };
    if top {
        tab.before_acted = was_acted_on;
        let name = tab.name.clone();
        let by_address =
            known.came_of.is_some() && known.came_of.as_deref() == frame["loaderId"].as_str();
        if by_address {
            known.acted.remove(&name);
        }
        let Some(tab) = known.of(session) else { return };
        frame["loaderId"]
            .as_str()
            .unwrap_or_default()
            .clone_into(&mut tab.document);
        let address = format!(
            "{}{}",
            frame["url"].as_str().unwrap_or_default(),
            frame["urlFragment"].as_str().unwrap_or_default()
        );
        tab.turned_to(&address);
        // What this page was itself answered with is of it, though it came before it was there.
        if let Some(asked) = tab.request(&frame["loaderId"], session)
            && matches!(asked.outcome, Outcome::Answered(status, _) if status >= 400)
        {
            tab.failures = 1;
        }
        // What ran in the page before is gone with it; while another it could have reached this
        // one from is there, it may be here too.
        let name = tab.name.clone();
        known.scripted.remove(&name);
        if !known.scripted.is_empty() {
            known.scripted.insert(name);
        }
    } else {
        // Of a frame's things only that frame's go, which a session of its own tells apart;
        // one of the page's own process shares its numbers, which are never given again.
        tab.references
            .forget(session.filter(|session| *session != tab.session));
    }
}

fn asked(known: &mut Known, session: Option<&str>, said: &Value) {
    let request = &said["request"];
    let address = request["url"].as_str().unwrap_or_default();
    if let Some(host) = host_of(address)
        && known.hosts.len() < MOST_HOSTS
    {
        known.hosts.insert(host);
    }
    known.asked += 1;
    let number = known.asked;
    if let (Some(worker), Some(name)) = (
        session
            .and_then(|session| known.workers.get(session))
            .cloned(),
        said["requestId"].as_str(),
    ) {
        known.asked_by.is(name, Some(worker));
    }
    let (Some(tab), Some(session)) = (known.of(session), session) else {
        return;
    };
    // One sent on elsewhere is told again by the same name: what it was answered with is that.
    if let Some(before) = tab.request(&said["requestId"], Some(session)) {
        let status = said["redirectResponse"]["status"].as_u64().unwrap_or(302);
        before.outcome = Outcome::Answered(
            u16::try_from(status).unwrap_or(302),
            "sent elsewhere".to_owned(),
        );
    }
    if address.starts_with("data:") || address.starts_with("blob:") {
        return;
    }
    if tab.asked.len() == KEPT {
        tab.asked.pop_front();
    }
    let kind = said["type"]
        .as_str()
        .unwrap_or("Other")
        .to_ascii_lowercase();
    let path = address.split(['?', '#']).next().unwrap_or_default();
    let apart =
        kind == "other" && said["initiator"]["type"] == "other" && path.ends_with("/favicon.ico");
    tab.asked.push_back(Request {
        number,
        apart,
        told: None,
        failing_told: false,
        id: (
            said["requestId"].as_str().unwrap_or_default().to_owned(),
            session.to_owned(),
        ),
        of: said["loaderId"].as_str().unwrap_or_default().to_owned(),
        made_by: (said["type"] == "Script" && said["initiator"]["type"] == "other")
            .then(|| said["initiator"]["url"].as_str().map(str::to_owned))
            .flatten(),
        method: request["method"].as_str().unwrap_or("GET").to_owned(),
        address: cut(&tidy(address), 1_000),
        lasts: matches!(
            kind.as_str(),
            "eventsource" | "websocket" | "media" | "ping"
        ),
        kind,
        outcome: Outcome::Waiting,
        began: Instant::now(),
        took: None,
        headers: headers(&request["headers"]),
        answered: Vec::new(),
    });
}

fn failed(known: &mut Known, session: Option<&str>, said: &Value) {
    let Some(tab) = known.of(session) else { return };
    let given_up = said["canceled"].as_bool() == Some(true);
    let Some(request) = tab.request(&said["requestId"], session) else {
        return;
    };
    // A page that gives up on one itself, by going elsewhere for one, has not failed in it.
    let already = matches!(request.outcome, Outcome::Answered(status, _) if status >= 400);
    let why = said["errorText"].as_str().unwrap_or("it failed");
    request.outcome = Outcome::Failed(if given_up {
        "given up by the page".to_owned()
    } else {
        cut(&tidy(why.trim_start_matches("net::")), 200)
    });
    request.took = u64::try_from(request.began.elapsed().as_millis()).ok();
    if !(given_up || already || request.apart) {
        tab.failures += 1;
    }
}

/// What a page at `address` shares what it keeps with: its scheme, host and port.
fn origin_of(address: &str) -> Option<String> {
    let scheme = address.split("://").next()?;
    matches!(scheme, "http" | "https")
        .then(|| host_of(address))?
        .map(|host| format!("{scheme}://{host}"))
}

/// The host an address on the web is at, with its port where it says one.
#[must_use]
pub fn host_of(address: &str) -> Option<String> {
    let after = ["https://", "http://", "wss://", "ws://"]
        .iter()
        .find_map(|scheme| address.strip_prefix(scheme))?;
    let host = after.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// What was logged, as it reads in a console.
fn logged(args: &Value) -> String {
    let one = |arg: &Value| match arg["type"].as_str() {
        Some("string") => arg["value"].as_str().unwrap_or_default().to_owned(),
        Some("undefined") => "undefined".to_owned(),
        _ if !arg["value"].is_null() => arg["value"].to_string(),
        _ => match arg["preview"]["properties"].as_array() {
            Some(properties) => {
                let of: Vec<String> = properties
                    .iter()
                    .map(|p| {
                        format!(
                            "{}: {}",
                            p["name"].as_str().unwrap_or_default(),
                            p["value"].as_str().unwrap_or_default()
                        )
                    })
                    .collect();
                format!("{{{}}}", of.join(", "))
            }
            None => arg["description"]
                .as_str()
                .or_else(|| arg["unserializableValue"].as_str())
                .unwrap_or("null")
                .to_owned(),
        },
    };
    let parts: Vec<String> = args.as_array().into_iter().flatten().map(one).collect();
    parts.join(" ")
}

fn came_from(stack: &Value) -> Option<String> {
    let frame = stack["callFrames"].get(0)?;
    let url = frame["url"].as_str().filter(|url| !url.is_empty())?;
    let line = frame["lineNumber"].as_i64().unwrap_or_default() + 1;
    Some(format!("{}:{line}", cut(&tidy(url), 200)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // What a page that broke would have sent, and where it was going, are given up with it: nobody is
    // asked about either once it is opened again.
    #[tokio::test]
    async fn a_page_that_broke_leaves_nothing_waiting() {
        let (hosts, _browsers) = tokio::io::duplex(1 << 16);
        let (_says, listened) = tokio::io::duplex(1 << 16);
        let wire = Wire::open(listened, hosts, |_, _| {});
        let state = State::new(Some(Whose::Web));
        let hear = |session: Option<&str>, method: &str, params: Value| {
            state.hear(
                &wire,
                &Event {
                    session: session.map(str::to_owned),
                    method: method.to_owned(),
                    params,
                },
            );
        };
        state.known().begun = true;
        let target = json!({ "targetId": "page", "type": "page", "url": "", "title": "" });
        hear(
            None,
            "Target.attachedToTarget",
            json!({ "sessionId": "s", "targetInfo": target }),
        );
        let at = "http://shop.example/";
        hear(
            Some("s"),
            "Page.frameNavigated",
            json!({ "frame": { "id": "page", "url": at } }),
        );
        {
            let mut known = state.known();
            known.sites = Some(vec!["shop.example".to_owned()]);
            let page = known.page_of(Some("s")).unwrap();
            known.acted.insert(page.0, page.1);
        }
        let asks = |request: &str, kind: &str, method: &str| {
            hear(
                None,
                "Fetch.requestPaused",
                json!({ "requestId": request, "networkId": request, "frameId": "page",
                        "resourceType": kind,
                        "request": { "url": at, "method": method, "headers": {} } }),
            );
        };
        asks("order", "XHR", "POST");
        asks("next", "Document", "GET");
        assert_eq!(state.known().changing.len(), 1);
        assert_eq!(state.known().later.len(), 1);
        hear(Some("s"), "Inspector.targetCrashed", json!({}));
        let known = state.known();
        assert!(known.changing.is_empty() && known.later.is_empty() && known.going.is_empty());
    }

    /// A browser with the agent's own page at this computer in its one tab, and what it is told.
    struct Beside {
        state: Arc<State>,
        wire: Wire,
        told: tokio::io::DuplexStream,
        _says: tokio::io::DuplexStream,
    }

    impl Beside {
        fn new() -> Self {
            let (hosts, told) = tokio::io::duplex(1 << 20);
            let (says, listened) = tokio::io::duplex(1 << 16);
            let beside = Self {
                state: Arc::new(State::new(Some(Whose::Own))),
                wire: Wire::open(listened, hosts, |_, _| {}),
                told,
                _says: says,
            };
            beside.state.known().begun = true;
            beside
                .state
                .known()
                .reaches
                .insert("pay.example".to_owned());
            let target = json!({ "targetId": "page", "type": "page", "url": "", "title": "" });
            beside.hear(
                None,
                "Target.attachedToTarget",
                json!({ "sessionId": "s", "targetInfo": target }),
            );
            beside.is_at("page", "http://localhost:8130/shop", "own");
            beside
        }

        fn hear(&self, session: Option<&str>, method: &str, params: Value) {
            let (session, method) = (session.map(str::to_owned), method.to_owned());
            let event = Event {
                session,
                method,
                params,
            };
            self.state.hear(&self.wire, &event);
            State::looks_again(&self.state, &self.wire);
        }

        /// `frame` has the page at `url`, by the browser's name for that.
        fn is_at(&self, frame: &str, url: &str, loader: &str) {
            let frame = json!({ "id": frame, "url": url, "loaderId": loader });
            self.hear(Some("s"), "Page.frameNavigated", json!({ "frame": frame }));
        }

        /// `frame` asks for `url`, by `network` among what its page asks for.
        fn asks(&self, request: &str, frame: &str, url: &str, kind: &str, network: Option<&str>) {
            self.asks_with(request, frame, url, kind, network, json!({}));
        }

        fn asks_with(
            &self,
            request: &str,
            frame: &str,
            url: &str,
            kind: &str,
            network: Option<&str>,
            headers: Value,
        ) {
            let asked = json!({ "url": url, "method": "GET", "headers": headers });
            self.hear(
                None,
                "Fetch.requestPaused",
                json!({ "requestId": request, "networkId": network, "frameId": frame,
                        "resourceType": kind, "request": asked }),
            );
        }

        /// The browser says that `network` is asked for by the page it calls `loader`.
        fn says_by_which(&self, network: &str, loader: &str) {
            let request = json!({ "url": "http://localhost:8130/x", "method": "GET" });
            self.hear(
                Some("s"),
                "Network.requestWillBeSent",
                json!({ "requestId": network, "loaderId": loader, "type": "Fetch",
                        "request": request }),
            );
        }

        /// What became of each request by now: let go, or not.
        async fn became(&mut self) -> Vec<(String, bool)> {
            use tokio::io::AsyncReadExt as _;
            let (mut bytes, mut chunk) = (Vec::new(), vec![0u8; 1 << 16]);
            let quiet = std::time::Duration::from_millis(50);
            while let Ok(Ok(read)) = tokio::time::timeout(quiet, self.told.read(&mut chunk)).await {
                bytes.extend_from_slice(&chunk[..read]);
            }
            (bytes.split(|byte| *byte == 0))
                .filter_map(|one| serde_json::from_slice::<Value>(one).ok())
                .filter_map(|one| {
                    let let_go = match one["method"].as_str()? {
                        "Fetch.continueRequest" => true,
                        "Fetch.failRequest" => false,
                        _ => return None,
                    };
                    Some((one["params"]["requestId"].as_str()?.to_owned(), let_go))
                })
                .collect()
        }
    }

    const HERE: &str = "http://localhost:8130/x";
    const PAY: &str = "http://pay.example/";

    fn of(request: &str, let_go: bool) -> (String, bool) {
        (request.to_owned(), let_go)
    }

    // What a page of the web asks this computer for as it comes may be heard of before the page is:
    // it is not taken for the agent's own page's, which was there until then, and is not let.
    #[tokio::test]
    async fn a_page_of_the_web_asks_nothing_here_before_it_is_known_to_be_there() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.asks("early", "page", HERE, "Fetch", Some("n1"));
        beside.asks("unnamed", "page", HERE, "Fetch", None);
        assert_eq!(
            beside.became().await,
            [of("to-pay", true), of("unnamed", false)]
        );
        beside.is_at("page", PAY, "pay");
        beside.says_by_which("n1", "pay");
        assert_eq!(beside.became().await, [of("early", false)]);
        let news = beside.state.known().news.clone();
        assert!(
            news.iter()
                .any(|one| one.contains("a page of pay.example asked for")),
            "{news:?}"
        );
    }

    // And what the agent's own page asks for meanwhile is let, as soon as the browser says that it
    // is its, or the request does.
    #[tokio::test]
    async fn its_own_page_still_asks_here_as_it_goes_to_one_of_the_web() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.asks("late", "page", HERE, "Fetch", Some("n1"));
        let own = json!({ "Referer": "http://localhost:8130/shop" });
        beside.asks_with("last", "page", HERE, "Ping", None, own);
        assert_eq!(
            beside.became().await,
            [of("to-pay", true), of("last", true)]
        );
        beside.says_by_which("n1", "own");
        assert_eq!(beside.became().await, [of("late", true)]);
        // Nothing came of going there, and once what it would have sent is past, nothing is waited for.
        let gone = json!({ "requestId": "pay", "errorText": "net::ERR_ABORTED" });
        beside.hear(Some("s"), "Network.loadingFailed", gone);
        beside.asks("after", "page", HERE, "Fetch", Some("n2"));
        assert_eq!(beside.became().await, []);
        beside.says_by_which("n2", "own");
        assert_eq!(beside.became().await, [of("after", true)]);
        beside.state.known().web_left = Instant::now().checked_sub(LATE * 2);
        beside.asks("alone", "page", HERE, "Fetch", Some("n3"));
        assert_eq!(beside.became().await, [of("alone", true)]);
    }

    // A page of the web sends nothing here with its last breath either, heard of once the agent's own
    // page is there again.
    #[tokio::test]
    async fn a_page_of_the_web_asks_nothing_here_as_it_goes() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        beside.asks("breath", "page", HERE, "Ping", None);
        beside.asks("theirs", "page", HERE, "Fetch", Some("n1"));
        beside.asks("its-own", "page", HERE, "Fetch", Some("n2"));
        assert_eq!(
            beside.became().await,
            [of("to-pay", true), of("back", true), of("breath", false)]
        );
        beside.says_by_which("n1", "pay");
        beside.says_by_which("n2", "paid");
        assert_eq!(
            beside.became().await,
            [of("theirs", false), of("its-own", true)]
        );
    }

    // A worker asks by the name of the page that made it, and is told of in a session of its own: it is
    // let where that page is the agent's own, and one told of while another is on its way there is not.
    #[tokio::test]
    async fn a_worker_asks_here_where_its_own_page_made_it_and_no_other_does() {
        let worker = |beside: &Beside, name: &str, url: &str| {
            let info = json!({ "targetId": name, "type": "worker", "url": url });
            let session = format!("s-{name}");
            let attached = json!({ "sessionId": session, "targetInfo": info });
            beside.hear(Some("s"), "Target.attachedToTarget", attached);
        };
        let asks = |beside: &Beside, name: &str| {
            beside.asks(name, "page", HERE, "Fetch", Some(name));
            beside.hear(
                Some(&format!("s-{name}")),
                "Network.requestWillBeSent",
                json!({ "requestId": name, "loaderId": "", "type": "Fetch",
                        "request": { "url": HERE, "method": "GET" } }),
            );
        };
        let words = "data:text/javascript,1";
        let mut beside = Beside::new();
        worker(&beside, "first", words);
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        worker(&beside, "second", words);
        worker(&beside, "third", "blob:http://localhost:8130/0");
        worker(&beside, "fourth", "blob:http://pay.example/0");
        for name in ["first", "second", "third", "fourth"] {
            asks(&beside, name);
        }
        assert_eq!(
            beside.became().await,
            [
                of("to-pay", true),
                of("first", true),
                of("second", false),
                of("third", true),
                of("fourth", false)
            ]
        );
        beside.is_at("page", PAY, "pay");
        worker(&beside, "fifth", words);
        asks(&beside, "first");
        asks(&beside, "fifth");
        assert_eq!(
            beside.became().await,
            [of("first", true), of("fifth", false)]
        );
    }

    // What the browser never says of is not let, and keeps nothing waiting: nor does it come to be let
    // as the page of the web is forgotten.
    #[tokio::test]
    async fn what_is_never_said_to_be_its_own_is_not_let_in_the_end() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.asks("unsaid", "page", HERE, "Fetch", Some("n1"));
        assert_eq!(beside.became().await, [of("to-pay", true)]);
        let gone = json!({ "requestId": "pay", "errorText": "net::ERR_ABORTED" });
        beside.hear(Some("s"), "Network.loadingFailed", gone);
        beside.state.known().web_left = Instant::now().checked_sub(LATE * 2);
        beside.hear(
            Some("s"),
            "Page.frameStartedLoading",
            json!({ "frameId": "x" }),
        );
        assert_eq!(beside.became().await, []);
        beside.state.known().by_which[0].since =
            Instant::now().checked_sub(SAYS_BY_WHICH * 2).unwrap();
        beside.hear(
            Some("s"),
            "Page.frameStartedLoading",
            json!({ "frameId": "x" }),
        );
        assert_eq!(beside.became().await, [of("unsaid", false)]);
    }

    // A frame a page of the web makes may ask before anybody hears that it is there: whose it is is
    // waited for.
    #[tokio::test]
    async fn a_frame_nobody_has_heard_of_is_nobodys_until_they_do() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        beside.asks("framed", "frame", HERE, "Document", Some("n1"));
        assert_eq!(beside.became().await, [of("to-pay", true)]);
        let attached = json!({ "frameId": "frame", "parentFrameId": "page" });
        beside.hear(Some("s"), "Page.frameAttached", attached);
        assert_eq!(beside.became().await, [of("framed", false)]);

        let mut alone = Beside::new();
        alone.asks("framed", "frame", HERE, "Document", Some("n1"));
        assert_eq!(alone.became().await, [of("framed", true)]);
    }

    fn attach_frame(beside: &Beside, session: &str, frame: &str, parent: &str) {
        let attached = json!({ "frameId": frame, "parentFrameId": parent });
        beside.hear(Some(session), "Page.frameAttached", attached);
    }
    fn at(beside: &Beside, session: &str, frame: &str, url: &str, loader: &str) {
        let frame = json!({ "id": frame, "url": url, "loaderId": loader });
        beside.hear(
            Some(session),
            "Page.frameNavigated",
            json!({ "frame": frame }),
        );
    }
    fn sent(beside: &Beside, session: &str, network: &str, loader: &str) {
        beside.hear(
            Some(session),
            "Network.requestWillBeSent",
            json!({ "requestId": network, "loaderId": loader, "type": "Fetch",
                    "request": { "url": HERE, "method": "GET" } }),
        );
    }
    fn popup(beside: &Beside, opener: &str) {
        let target = json!({ "targetId": "pop", "type": "page", "url": "", "title": "",
                             "openerId": opener, "openerFrameId": opener });
        beside.hear(
            None,
            "Target.attachedToTarget",
            json!({ "sessionId": "sp", "targetInfo": target }),
        );
    }
    fn post(beside: &Beside, request: &str, frame: &str, url: &str, network: &str, headers: Value) {
        let asked = json!({ "url": url, "method": "POST", "headers": headers });
        beside.hear(
            None,
            "Fetch.requestPaused",
            json!({ "requestId": request, "networkId": network, "frameId": frame,
                    "resourceType": "Document", "request": asked }),
        );
    }
    async fn none_let(beside: &mut Beside, which: &str) {
        let became = beside.became().await;
        assert!(!became.contains(&of(which, true)), "LET GO: {became:?}");
    }

    // A page of the web that is led on before it was said to be there is one of the web still.
    #[tokio::test]
    async fn a_page_of_the_web_led_on_before_it_was_there_still_asks_nothing_here() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.asks("early", "page", HERE, "Fetch", Some("n1"));
        beside.asks(
            "leads",
            "page",
            "http://localhost:8130/leads",
            "Document",
            Some("leads"),
        );
        none_let(&mut beside, "early").await;
    }

    // One of the agent's own that is heard of late says nothing of the one that comes after it.
    #[tokio::test]
    async fn a_page_heard_of_late_hides_none_on_its_way() {
        let mut beside = Beside::new();
        beside.asks(
            "to-b",
            "page",
            "http://localhost:8130/b",
            "Document",
            Some("b"),
        );
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", "http://localhost:8130/b", "b");
        beside.asks("early", "page", HERE, "Ping", None);
        none_let(&mut beside, "early").await;
    }

    // A frame of the web that goes to words of its own, and so has no address, is of the web still.
    #[tokio::test]
    async fn a_frame_of_the_web_that_gives_up_its_address_is_of_the_web_still() {
        let mut beside = Beside::new();
        attach_frame(&beside, "s", "f1", "page");
        beside.asks("to-pay", "f1", PAY, "Document", Some("pay"));
        at(&beside, "s", "f1", PAY, "pay");
        beside.asks("known", "f1", HERE, "Fetch", Some("n0"));
        at(
            &beside,
            "s",
            "f1",
            "data:text/html,<script>fetch()</script>",
            "d1",
        );
        sent(&beside, "s", "n1", "d1");
        beside.asks("data", "f1", HERE, "Fetch", Some("n1"));
        none_let(&mut beside, "data").await;
    }

    // So is a window one opened, once the page that opened it has gone.
    #[tokio::test]
    async fn a_window_of_the_web_that_gives_up_its_address_is_of_the_web_still() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        popup(&beside, "page");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        beside.asks("pop-before", "pop", HERE, "Fetch", Some("n0"));
        at(&beside, "sp", "pop", "about:blank", "ab");
        sent(&beside, "sp", "n1", "ab");
        beside.asks("pop-after", "pop", HERE, "Fetch", Some("n1"));
        none_let(&mut beside, "pop-after").await;
    }

    // And one that a frame opened which is there no more.
    #[tokio::test]
    async fn a_window_a_frame_of_the_web_opened_outlives_the_frame_and_not_whose_it_is() {
        let mut beside = Beside::new();
        attach_frame(&beside, "s", "f1", "page");
        beside.asks("to-pay", "f1", PAY, "Document", Some("pay"));
        at(&beside, "s", "f1", PAY, "pay");
        popup(&beside, "f1");
        beside.asks("before", "pop", HERE, "Fetch", Some("n0"));
        beside.hear(
            Some("s"),
            "Page.frameDetached",
            json!({ "frameId": "f1", "reason": "remove" }),
        );
        beside.asks("after", "pop", HERE, "Fetch", Some("n1"));
        none_let(&mut beside, "after").await;
    }

    // What a frame of the web asked that was taken away is not let as its page goes.
    #[tokio::test]
    async fn a_frame_taken_from_a_page_of_the_web_is_not_let_as_that_page_goes() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        attach_frame(&beside, "s", "f", "page");
        beside.hear(
            Some("s"),
            "Page.frameDetached",
            json!({ "frameId": "f", "reason": "remove" }),
        );
        beside.asks("breath", "f", HERE, "Ping", None);
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        none_let(&mut beside, "breath").await;
    }

    // What waits for the browser to say who asked is not let for having waited.
    #[tokio::test]
    async fn what_waits_is_not_let_for_having_waited() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        beside.asks("breath", "page", HERE, "Fetch", Some("n1"));
        beside.state.known().web_left = Instant::now().checked_sub(LATE * 2);
        beside.hear(
            Some("s"),
            "Page.frameStartedLoading",
            json!({ "frameId": "page" }),
        );
        none_let(&mut beside, "breath").await;
    }

    // Of several pages of the web in turn, the last words of each are of the web.
    #[tokio::test]
    async fn the_page_of_the_web_before_the_last_asks_nothing_here_either() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        beside.asks("to-pay2", "page", PAY, "Document", Some("pay2"));
        beside.is_at("page", PAY, "pay2");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        sent(&beside, "s", "n1", "pay");
        beside.asks("breath", "page", HERE, "Fetch", Some("n1"));
        none_let(&mut beside, "breath").await;
    }

    // A form sent from a frame of the web is that frame's, though what it goes to has a name of its
    // own.
    #[tokio::test]
    async fn a_form_of_a_frame_of_the_web_is_not_sent_here() {
        let mut beside = Beside::new();
        attach_frame(&beside, "s", "f1", "page");
        beside.asks("to-pay", "f1", PAY, "Document", Some("pay"));
        sent(&beside, "s", "post", "post");
        let says = json!({ "Referer": "http://pay.example/", "Origin": "http://pay.example" });
        post(
            &beside,
            "posted",
            "f1",
            "http://localhost:8130/transfer",
            "post",
            says,
        );
        none_let(&mut beside, "posted").await;
    }

    // A page of the web leads to no machine of its person's network, heard of before it is there or
    // after.
    #[tokio::test]
    async fn a_page_of_the_web_on_its_way_leads_to_no_machine_of_its_persons() {
        let mut beside = Beside::new();
        beside
            .state
            .known()
            .reaches
            .insert("192.168.1.1".to_owned());
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        let says = json!({ "Referer": "http://pay.example/", "Origin": "http://pay.example" });
        post(
            &beside,
            "router",
            "page",
            "http://192.168.1.1/apply",
            "post",
            says,
        );
        none_let(&mut beside, "router").await;
    }

    // The agent's own page that comes back from one of the web has what it asks for first, which says
    // whose it is.
    #[tokio::test]
    async fn its_own_page_that_comes_back_asks_here_before_it_is_known_to_be_there() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        let own = json!({ "Referer": "http://localhost:8130/paid" });
        beside.asks_with(
            "style",
            "page",
            "http://localhost:8130/app.css",
            "Stylesheet",
            Some("n1"),
            own,
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        beside.says_by_which("n1", "paid");
        let became = beside.became().await;
        assert!(became.contains(&of("style", true)), "REFUSED: {became:?}");
    }

    // A window heard of before the page of the web that opened it is not taken for the agent's own.
    #[tokio::test]
    async fn a_window_heard_of_before_the_page_that_opened_it_is_not_its_owns() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        popup(&beside, "page");
        beside.is_at("page", PAY, "pay");
        sent(&beside, "sp", "n1", "x");
        beside.asks("pop", "pop", HERE, "Fetch", Some("n1"));
        none_let(&mut beside, "pop").await;
    }

    // Nor are the last words of a frame that is gone with its page.
    #[tokio::test]
    async fn the_last_words_of_a_frame_that_is_gone_are_not_let() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        attach_frame(&beside, "s", "f", "page");
        beside.hear(
            Some("s"),
            "Page.frameDetached",
            json!({ "frameId": "f", "reason": "remove" }),
        );
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        beside.asks("breath", "f", HERE, "Ping", None);
        none_let(&mut beside, "breath").await;
    }

    // The frames of a page go with it, which the browser does not say of each.
    #[tokio::test]
    async fn nothing_is_kept_of_frames_that_are_gone() {
        let beside = Beside::new();
        for n in 0..200 {
            beside.is_at("page", PAY, &format!("pay{n}"));
            attach_frame(&beside, "s", &format!("f{n}"), "page");
            beside.is_at("page", "http://localhost:8130/shop", &format!("own{n}"));
        }
        let known = beside.state.known();
        let kept = (
            known.frames.len(),
            known.here_too.len(),
            known.inside.len(),
            known.framed.len(),
        );
        drop(known);
        assert_eq!(kept, (0, 1, 0, 1));
    }

    // What has no name of its own and no frame anybody knows is never told more of: it is not waited
    // for.
    #[tokio::test]
    async fn what_nobody_can_place_is_decided_at_once() {
        let mut beside = Beside::new();
        beside.is_at("page", PAY, "pay");
        attach_frame(&beside, "s", "f", "page");
        beside.is_at("page", "http://localhost:8130/shop", "own2");
        beside.asks("own-gone-frame", "gone", HERE, "Ping", None);
        let became = beside.became().await;
        assert!(
            !became.is_empty(),
            "WAITS: {:?}",
            beside.state.known().by_which.len()
        );
    }

    fn worker_of(beside: &Beside, session: &str, name: &str) {
        let info = json!({ "targetId": name, "type": "worker", "url": "data:text/javascript,1" });
        beside.hear(
            Some(session),
            "Target.attachedToTarget",
            json!({ "sessionId": format!("s-{name}"), "targetInfo": info }),
        );
    }

    // A worker a page of the web makes as it leads back is not of the page it leads to.
    #[tokio::test]
    async fn a_worker_made_by_a_page_of_the_web_as_it_leads_back_is_of_the_web() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        worker_of(&beside, "s", "w");
        beside.asks("of-pay", "w", HERE, "Fetch", Some("n1"));
        sent(&beside, "s-w", "n1", "");
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        none_let(&mut beside, "of-pay").await;
    }

    // As the browser told it: a frame of the web in the agent's own page reports something as that
    // page goes on to another.
    #[tokio::test]
    async fn the_last_words_of_a_frame_of_the_web_are_not_let_as_its_own_page_goes() {
        let mut beside = Beside::new();
        attach_frame(&beside, "s", "f1", "page");
        beside.asks("to-pay", "f1", PAY, "Document", Some("pay"));
        let target = json!({ "targetId": "f1", "type": "iframe", "url": "", "title": "" });
        beside.hear(
            Some("s"),
            "Target.attachedToTarget",
            json!({ "sessionId": "s2", "targetInfo": target }),
        );
        at(&beside, "s2", "f1", PAY, "pay");
        beside.hear(
            Some("s"),
            "Page.frameDetached",
            json!({ "frameId": "f1", "reason": "swap" }),
        );
        beside.asks(
            "next",
            "page",
            "http://localhost:8130/next",
            "Document",
            Some("next"),
        );
        beside.hear(
            Some("s"),
            "Target.detachedFromTarget",
            json!({ "sessionId": "s2" }),
        );
        beside.is_at("page", "http://localhost:8130/next", "next");
        beside.hear(
            Some("s"),
            "Page.frameDetached",
            json!({ "frameId": "f1", "reason": "remove" }),
        );
        let says = json!({ "Origin": "http://pay.example", "Referer": "http://pay.example/" });
        beside.asks_with("breath", "f1", HERE, "Ping", None, says);
        none_let(&mut beside, "breath").await;
    }

    // A request that says it is of the web is, wherever its frame is by then.
    #[tokio::test]
    async fn a_page_of_the_web_that_says_who_it_is_is_believed() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.asks(
            "leads",
            "page",
            "http://localhost:8130/leads",
            "Document",
            Some("leads"),
        );
        let says = json!({ "Origin": "http://pay.example" });
        beside.asks_with("early", "page", HERE, "Fetch", Some("n1"), says);
        none_let(&mut beside, "early").await;
    }

    // An empty frame in a page of the web asks by that page's name, and is not the agent's own once
    // the page is another.
    #[tokio::test]
    async fn an_empty_frame_in_a_page_of_the_web_is_not_its_own_by_its_pages_name() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        attach_frame(&beside, "s", "f", "page");
        at(&beside, "s", "f", "about:blank", "inner");
        sent(&beside, "s", "n1", "inner");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        // A frame with no address asks by its page's name, as the browser tells it.
        beside.asks("breath", "page", HERE, "Fetch", Some("n1"));
        none_let(&mut beside, "breath").await;
    }

    // What a browser asks ahead, whether a page of the web may ask, is for that page.
    #[tokio::test]
    async fn what_is_asked_ahead_for_a_page_of_the_web_is_not_let() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        sent(&beside, "s", "n1", "");
        let says = json!({ "Origin": "http://pay.example" });
        beside.asks_with("preflight", "page", HERE, "XHR", Some("n1"), says);
        none_let(&mut beside, "preflight").await;
    }

    // A worker of the agent's own page asks its server a moment after a page of the web was there.
    #[tokio::test]
    async fn its_own_pages_worker_asks_here_after_one_of_the_web_was_there() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        let info = json!({ "targetId": "w", "type": "worker",
                           "url": "blob:http://localhost:8130/0-0" });
        beside.hear(
            Some("s"),
            "Target.attachedToTarget",
            json!({ "sessionId": "sw", "targetInfo": info }),
        );
        sent(&beside, "sw", "n1", "");
        beside.asks("worker", "page", HERE, "XHR", Some("n1"));
        let became = beside.became().await;
        assert!(became.contains(&of("worker", true)), "WAITS: {became:?}");
    }

    // A page of the web two pages ago is still of the web.
    #[tokio::test]
    async fn a_page_of_the_web_two_pages_ago_asks_nothing_here() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        beside.is_at("page", "http://localhost:8130/thanks", "thanks");
        beside.asks("breath", "page", HERE, "Ping", None);
        none_let(&mut beside, "breath").await;
    }

    fn sw(beside: &Beside, parent: Option<&str>, session: &str, url: &str) {
        let info = json!({ "targetId": "sw", "type": "service_worker", "url": url });
        beside.hear(
            parent,
            "Target.attachedToTarget",
            json!({ "sessionId": session, "targetInfo": info }),
        );
    }
    fn long_ago(beside: &Beside) {
        let mut known = beside.state.known();
        if known.web_left.is_some() {
            known.web_left = Instant::now().checked_sub(LATE * 2);
        }
    }

    // A service worker is told of by the browser and by its page, and runs on once the page is gone.
    #[tokio::test]
    async fn a_worker_told_of_twice_is_gone_with_the_last_it_is_told_of_in() {
        let mut beside = Beside::new();
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        sw(&beside, None, "w-root", "http://pay.example/sw.js");
        sw(&beside, Some("s"), "w-page", "http://pay.example/sw.js");
        beside.asks(
            "back",
            "page",
            "http://localhost:8130/paid",
            "Document",
            Some("paid"),
        );
        beside.hear(
            Some("s"),
            "Target.detachedFromTarget",
            json!({ "sessionId": "w-page" }),
        );
        beside.is_at("page", "http://localhost:8130/paid", "paid");
        long_ago(&beside);
        let says = json!({ "Referer": "http://pay.example/sw.js", "Origin": "http://pay.example" });
        beside.asks_with("of-the-worker", "sw", HERE, "Fetch", Some("n1"), says);
        none_let(&mut beside, "of-the-worker").await;
    }

    // A window of the web can lead the page that opened it elsewhere, but to no machine of its
    // person's network.
    #[tokio::test]
    async fn a_window_of_the_web_leads_the_page_that_opened_it_to_no_machine() {
        let mut beside = Beside::new();
        beside
            .state
            .known()
            .reaches
            .insert("192.168.1.1".to_owned());
        popup(&beside, "page");
        beside.asks("to-pay", "pop", PAY, "Document", Some("pay"));
        at(&beside, "sp", "pop", PAY, "pay");
        post(
            &beside,
            "router",
            "page",
            "http://192.168.1.1/apply",
            "r",
            json!({ "Origin": "null" }),
        );
        none_let(&mut beside, "router").await;
    }

    // Nor does a window nobody says who opened.
    #[tokio::test]
    async fn a_window_nobody_says_who_opened_goes_to_no_machine() {
        let mut beside = Beside::new();
        beside
            .state
            .known()
            .reaches
            .insert("192.168.1.1".to_owned());
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        beside.is_at("page", PAY, "pay");
        let target = json!({ "targetId": "pop", "type": "page", "url": "", "title": "" });
        beside.hear(
            None,
            "Target.attachedToTarget",
            json!({ "sessionId": "sp", "targetInfo": target }),
        );
        post(
            &beside,
            "router",
            "pop",
            "http://192.168.1.1/apply",
            "r",
            json!({ "Origin": "null" }),
        );
        none_let(&mut beside, "router").await;
    }

    // A frame that is taken away before its page is said to be there had it nonetheless.
    #[tokio::test]
    async fn a_frame_of_the_web_taken_away_as_it_comes_asks_nothing_here() {
        let mut beside = Beside::new();
        attach_frame(&beside, "s", "f1", "page");
        beside.asks("to-pay", "f1", PAY, "Document", Some("pay"));
        beside.hear(
            Some("s"),
            "Page.frameDetached",
            json!({ "frameId": "f1", "reason": "remove" }),
        );
        let says = json!({ "Referer": "http://pay.example/", "Origin": "http://pay.example" });
        beside.asks_with("breath", "f1", HERE, "Ping", None, says);
        none_let(&mut beside, "breath").await;
    }
    #[derive(Debug)]
    struct Files(std::sync::Mutex<Vec<String>>);
    impl Project for Files {
        fn file(
            &self,
            path: String,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, NoFile>> + Send>>
        {
            self.0.lock().unwrap().push(path);
            Box::pin(async { Ok(b"x".to_vec()) })
        }
    }

    // The project's files are for the agent's own pages, and for no page of the web on its way.
    #[tokio::test]
    async fn a_page_of_the_web_is_given_no_file_of_the_project_as_it_comes() {
        let beside = Beside::new();
        let files = std::sync::Arc::new(Files(std::sync::Mutex::default()));
        beside.state.known().project = Some(files.clone());
        beside.asks("to-pay", "page", PAY, "Document", Some("pay"));
        let says = json!({ "Referer": "http://pay.example/" });
        beside.asks_with(
            "file",
            "page",
            "http://project.localhost/secret.js",
            "Script",
            Some("n1"),
            says,
        );
        assert!(
            files.0.lock().unwrap().is_empty(),
            "GIVEN: {:?}",
            files.0.lock().unwrap()
        );
    }

    // What waits for the browser to say who asked is decided in time though it says nothing more.
    #[tokio::test]
    async fn what_waits_is_decided_though_nothing_more_happens() {
        let mut beside = Beside::new();
        beside.is_at("page", PAY, "pay");
        beside.asks("unsaid", "page", HERE, "Fetch", Some("n1"));
        tokio::time::sleep(SAYS_BY_WHICH + Duration::from_secs(1)).await;
        let became = beside.became().await;
        assert_eq!(became, [of("unsaid", false)], "HELD STILL");
    }

    // A frame of another process goes with the page it was in, whichever is heard of first.
    #[tokio::test]
    async fn a_frame_told_of_apart_goes_with_its_page() {
        // A frame of another process is gone after its page is.
        let beside = Beside::new();
        beside.is_at("page", PAY, "pay");
        attach_frame(&beside, "s", "f1", "page");
        let target = json!({ "targetId": "f1", "type": "iframe", "url": "", "title": "" });
        beside.hear(
            Some("s"),
            "Target.attachedToTarget",
            json!({ "sessionId": "s2", "targetInfo": target }),
        );
        at(&beside, "s2", "f1", "http://ads.example/", "ad");
        beside.is_at("page", "http://localhost:8130/shop", "own2");
        beside.hear(
            Some("s"),
            "Target.detachedFromTarget",
            json!({ "sessionId": "s2" }),
        );
        long_ago(&beside);
        let known = beside.state.known();
        assert!(
            !known.is_the_web_about(),
            "ABOUT: {:?} {:?}",
            known.frames,
            known.coming
        );
    }

    // A shared worker of the web is about until it ends, and not after.
    #[tokio::test]
    async fn a_shared_worker_of_the_web_that_ended_is_about_no_more() {
        let beside = Beside::new();
        beside.is_at("page", PAY, "pay");
        let info =
            json!({ "targetId": "sh", "type": "shared_worker", "url": "http://pay.example/sh.js" });
        beside.hear(
            None,
            "Target.attachedToTarget",
            json!({ "sessionId": "w", "targetInfo": info }),
        );
        beside.hear(
            None,
            "Target.detachedFromTarget",
            json!({ "sessionId": "w" }),
        );
        beside.is_at("page", "http://localhost:8130/shop", "own2");
        long_ago(&beside);
        let known = beside.state.known();
        assert!(
            !known.is_the_web_about(),
            "ABOUT: {:?} {:?}",
            known.frames,
            known.coming
        );
    }

    // Nor are they for a worker of one.
    #[tokio::test]
    async fn a_worker_of_the_web_is_given_no_file_of_the_project() {
        let beside = Beside::new();
        let files = std::sync::Arc::new(Files(std::sync::Mutex::default()));
        beside.state.known().project = Some(files.clone());
        beside.is_at("page", PAY, "pay");
        sw(&beside, None, "w-root", "http://pay.example/sw.js");
        sw(&beside, Some("s"), "w-page", "http://pay.example/sw.js");
        beside.hear(
            Some("s"),
            "Target.detachedFromTarget",
            json!({ "sessionId": "w-page" }),
        );
        let says = json!({ "Referer": "http://pay.example/sw.js" });
        beside.asks_with(
            "file",
            "sw",
            "http://project.localhost/secret.json",
            "Fetch",
            Some("n1"),
            says,
        );
        assert!(
            files.0.lock().unwrap().is_empty(),
            "GIVEN: {:?}",
            files.0.lock().unwrap()
        );
    }

    // A frame can lead the page it is in as a window leads its opener, and no further.
    #[tokio::test]
    async fn a_frame_of_the_web_leads_the_page_it_is_in_to_no_machine() {
        let mut beside = Beside::new();
        beside
            .state
            .known()
            .reaches
            .insert("192.168.1.1".to_owned());
        attach_frame(&beside, "s", "f1", "page");
        beside.asks("to-pay", "f1", PAY, "Document", Some("pay"));
        at(&beside, "s", "f1", PAY, "pay");
        post(
            &beside,
            "router",
            "page",
            "http://192.168.1.1/apply",
            "r",
            json!({ "Origin": "null" }),
        );
        none_let(&mut beside, "router").await;
    }

    // A page that has nothing said of it, `Referrer-Policy: no-referrer`, makes workers from files as
    // any does: the browser says which page makes one.
    #[tokio::test]
    async fn a_worker_is_made_from_a_file_by_its_own_page_that_says_nothing_of_itself() {
        let mut beside = Beside::new();
        attach_frame(&beside, "s", "f1", "page");
        at(&beside, "s", "f1", PAY, "pay");
        for (name, by) in [
            (
                "own",
                json!({ "type": "other", "url": "http://localhost:8130/shop" }),
            ),
            ("theirs", json!({ "type": "other", "url": PAY })),
            (
                "script",
                json!({ "type": "script", "url": "http://localhost:8130/shop" }),
            ),
            ("nobodys", json!({ "type": "other" })),
        ] {
            beside.hear(
                Some("s"),
                "Network.requestWillBeSent",
                json!({ "requestId": name, "loaderId": "", "type": "Script", "initiator": by,
                        "request": { "url": HERE, "method": "GET" } }),
            );
            beside.asks(name, "page", HERE, "Other", Some(name));
        }
        assert_eq!(
            beside.became().await,
            [
                of("own", true),
                of("theirs", false),
                of("script", false),
                of("nobodys", false)
            ]
        );
    }

    // A worker several pages share is told of in the browser's name and in none's: what it asks for
    // is let where it is of the agent's own pages, by its address.
    #[tokio::test]
    async fn a_shared_worker_of_its_own_pages_asks_here() {
        let mut beside = Beside::new();
        beside.is_at("page", PAY, "pay");
        for (name, url) in [
            ("own", "blob:http://localhost:8130/0"),
            ("theirs", "blob:http://pay.example/0"),
            ("nobodys", "data:text/javascript,1"),
        ] {
            let info = json!({ "targetId": name, "type": "shared_worker", "url": url });
            let session = format!("s-{name}");
            let attached = json!({ "sessionId": session, "targetInfo": info });
            beside.hear(None, "Target.attachedToTarget", attached);
            beside.asks(name, name, HERE, "Fetch", Some(name));
            sent(&beside, &session, name, "");
        }
        assert_eq!(
            beside.became().await,
            [of("own", true), of("theirs", false), of("nobodys", false)]
        );
    }

    // A person who has the browser goes to a machine of theirs by its address, with a page of the web
    // about or not, and the agent's own step goes where it says.
    #[tokio::test]
    async fn a_step_and_a_person_go_to_a_machine_by_its_address() {
        let mut beside = Beside::new();
        beside
            .state
            .known()
            .reaches
            .insert("192.168.1.1".to_owned());
        beside.is_at("page", PAY, "pay");
        let router = "http://192.168.1.1/";
        beside.asks("led", "page", router, "Document", Some("n0"));
        beside.state.known().hands = Some(Hands {
            goes_to: Some(format!("{router}#lan")),
            ..Hands::default()
        });
        beside.asks("by-hand", "page", router, "Document", Some("n1"));
        {
            let mut known = beside.state.known();
            known.hands = None;
            known.departs = known.page_of(Some("s"));
            known.goes_to = Some(router.to_owned());
        }
        beside.asks("by-step", "page", router, "Document", Some("n2"));
        let became = beside.became().await;
        assert_eq!(
            became,
            [of("led", false), of("by-hand", true), of("by-step", true)]
        );
    }

    // What says that it is asked for from elsewhere is believed though no page of the web is known to
    // be about.
    #[tokio::test]
    async fn what_says_it_is_of_the_web_is_not_let_though_none_is_about() {
        let mut beside = Beside::new();
        let says = json!({ "Origin": "http://pay.example" });
        beside.asks_with("unheard-of", "page", HERE, "Fetch", Some("n1"), says);
        beside.asks("its-own", "page", HERE, "Fetch", Some("n2"));
        assert_eq!(
            beside.became().await,
            [of("unheard-of", false), of("its-own", true)]
        );
    }

    #[test]
    fn the_host_of_an_address_is_told_without_who_asks() {
        for (address, host) in [
            ("https://Example.com/a?b", Some("example.com")),
            ("http://a.example:8080", Some("a.example:8080")),
            ("https://me:secret@a.example/x", Some("a.example")),
            ("data:text/html,x", None),
            ("about:blank", None),
        ] {
            assert_eq!(host_of(address).as_deref(), host, "{address}");
        }
    }

    #[test]
    fn a_part_of_a_file_is_what_was_asked_of_what_there_is() {
        for (asked, part) in [
            ("bytes=0-3", Some((0, 3))),
            ("bytes=4-", Some((4, 9))),
            ("bytes=-3", Some((7, 9))),
            ("bytes=5-100", Some((5, 9))),
            ("bytes=10-", None),
            ("bytes=x", None),
            ("items=0-1", None),
        ] {
            assert_eq!(ranged(asked, 10), part, "{asked}");
        }
        assert_eq!(ranged("bytes=0-", 0), None);
    }

    // What a page logs is told as its console shows it, on one line.
    #[test]
    fn what_a_page_logs_is_told_as_its_console_shows_it() {
        let args = json!([
            { "type": "string", "value": "saved\nit" },
            { "type": "number", "value": 3 },
            { "type": "object", "preview": { "properties": [{ "name": "a", "value": "1" }] } },
            { "type": "undefined" },
        ]);
        assert_eq!(tidy(&logged(&args)), "saved it 3 {a: 1} undefined");
    }
}
