//! What is known of a browser as it goes: its tabs, what each has logged and asked for, and what
//! stands in the way.
//!
//! Fed by what the browser says as it says it ([`State::hear`]), where nothing may wait: a tab is
//! made ready the moment it opens, before anything of it has run, by answers sent back from
//! there. Everything a page can make more of is kept to a bound, the oldest let go of first.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use serde_json::{Value, json};
use tokio::sync::watch;

use crate::reading::References;
use crate::seen::{cut, tidy};
use crate::wire::{Event, Wire};

/// The most lines of a page's log, and of what it asked for, kept for one tab.
/// **Provisional**.
const KEPT: usize = 500;

/// The longest of one line of a log kept.
const LONGEST_LINE: usize = 2_000;

/// The most tabs open at once. **Provisional**: past it one a page opens is closed again.
pub const MOST_TABS: usize = 20;

/// The view every page is drawn in, in pixels.
pub const VIEW: (u32, u32) = (1280, 800);

/// A box of the browser's own a page has put up, which holds everything until it is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dialog {
    /// `alert`, `confirm`, `prompt` or `beforeunload`.
    pub kind: String,
    /// What it says.
    pub message: String,
    /// The session it is answered in.
    pub session: String,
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
    /// Whether it stays open for as long as its page does.
    lasts: bool,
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
    /// How many lines of it were read, or let go of.
    pub log_read: usize,
    /// How many of its errors were looked for to be told of unasked.
    pub log_told: usize,
    pub asked: VecDeque<Request>,
    pub asked_read: u64,
    /// The last whose failing was told of unasked.
    pub failures_told: u64,
    /// The errors logged and the requests that failed since its page was opened.
    pub errors: usize,
    pub failures: usize,
    pub dialog: Option<Dialog>,
    /// Why its page is gone, if it broke.
    pub broke: Option<String>,
    /// How often its page has changed address, so that one that did is told.
    pub went: u64,
    /// How large its view is.
    pub view: (u32, u32),
    /// Whether its pages are each to themselves the one in front.
    pub in_front: bool,
    pub chooser: Option<Chooser>,
}

/// A page about to go somewhere nobody was asked about, held until somebody is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Leaving {
    pub request: String,
    pub session: String,
    /// The tab it is in.
    pub tab: String,
    /// Where to.
    pub address: String,
}

#[derive(Debug, Default)]
pub(crate) struct Known {
    /// What its tabs are called, before their numbers.
    called: &'static str,
    /// Where its pages may go, each by its host; none where it is not asked about.
    pub sites: Option<Vec<String>>,
    /// Whether a step is being done, so that where it leads can be asked about.
    pub working: bool,
    /// Where that leads, held.
    pub leaving: Option<Leaving>,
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
    /// Whether the next page to open is the host's own, to make a film in.
    pub hiding: bool,
    pub filmed: Option<Film>,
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
    /// Of a browser whose tabs are named `tabs`-1 and on, and whose pages go only to the sites
    /// it is told of where it is `held`.
    #[must_use]
    pub fn new(tabs: &'static str, held: bool) -> Self {
        Self {
            known: Mutex::new(Known {
                called: tabs,
                sites: held.then(Vec::new),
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

    /// The tab `session` is of, itself or a frame in it.
    fn of(&mut self, session: Option<&str>) -> Option<&mut Tab> {
        let tab = &self.sessions.get(session?)?.tab;
        self.tabs.iter_mut().find(|of| of.name == *tab)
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

    fn news(&mut self, news: String) {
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
        self.log.push_back(Line {
            level,
            text: cut(&tidy(text), LONGEST_LINE),
            from,
            of_a_request,
        });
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
                    // One nobody has answered for so long is one held open on purpose.
                    && request.began.elapsed().as_secs() < 5
            })
            .count()
    }

    /// Its page is another's from here on.
    pub(crate) fn turned_to(&mut self, address: &str) {
        address.clone_into(&mut self.address);
        self.went += 1;
        self.references.forget(None);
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

    /// Take in what the browser says happened, and answer what has to be answered at once.
    pub fn hear(&self, wire: &Wire, event: &Event) {
        let session = event.session.as_deref();
        let said = &event.params;
        let mut known = self.known();
        match event.method.as_str() {
            "Target.attachedToTarget" => attached(&mut known, wire, session, said),
            "Target.detachedFromTarget" => detached(&mut known, said),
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
                if let Some(tab) = known.of(session) {
                    tab.broke = Some("the page broke, and is gone".to_owned());
                    tab.loading.clear();
                }
            }
            "Fetch.requestPaused" => paused(&mut known, wire, session, said),
            "Page.fileChooserOpened" => {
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
            "Page.screencastFrame" => {
                wire.tell(
                    session,
                    "Page.screencastFrameAck",
                    json!({ "sessionId": said["sessionId"] }),
                );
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
                return;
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
            "Page.frameNavigated" => navigated(&mut known, session, &said["frame"]),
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
                if let (false, Some(tab), Some(frame)) =
                    (stays, known.of(session), said["frameId"].as_str())
                {
                    tab.loading.insert(frame.to_owned());
                }
            }
            "Page.frameStoppedLoading" | "Page.frameDetached" => {
                if let (Some(tab), Some(frame)) = (known.of(session), said["frameId"].as_str()) {
                    tab.loading.remove(frame);
                }
            }
            "Page.javascriptDialogOpening" => {
                if let (Some(tab), Some(session)) = (known.of(session), session) {
                    tab.dialog = Some(Dialog {
                        kind: said["type"].as_str().unwrap_or("alert").to_owned(),
                        message: cut(&tidy(said["message"].as_str().unwrap_or_default()), 1_000),
                        session: session.to_owned(),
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
                    let failed = response["status"]
                        .as_u64()
                        .is_some_and(|status| status >= 400);
                    if failed && let Some(tab) = known.of(session) {
                        tab.failures += 1;
                    }
                }
            }
            "Network.loadingFailed" => failed(&mut known, session, said),
            "Browser.downloadWillBegin" => {
                let word = |name: &str| said[name].as_str().unwrap_or_default();
                let name = cut(&tidy(word("suggestedFilename")), 200);
                let number = known.downloads.len() + 1;
                known.news(format!(
                    "the page is giving a file, {name:?}: save keeps it, as download-{number}"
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
    let Some(request) = said["requestId"].as_str() else {
        return;
    };
    let address = said["request"]["url"].as_str().unwrap_or_default();
    if let (Some(path), Some(project)) = (crate::address::file_of(address), &known.project) {
        give(project, wire, session, said, path);
        return;
    }
    let goes = !is_top(known, session, &said["frameId"]) || known.may_go(address);
    if goes {
        wire.tell(
            session,
            "Fetch.continueRequest",
            json!({ "requestId": request }),
        );
        return;
    }
    let tab = known.of(session).map(|tab| tab.name.clone());
    if let (true, None, Some(session), Some(tab)) = (known.working, &known.leaving, session, tab) {
        known.leaving = Some(Leaving {
            request: request.to_owned(),
            session: session.to_owned(),
            tab,
            address: address.to_owned(),
        });
    } else {
        stop(wire, session, request);
        let address = cut(&tidy(address), 300);
        known.news(format!(
            "the page wanted to go to {address} by itself, and was stopped; navigate there if \
             it is wanted"
        ));
    }
}

/// Answer what a page asks of the project with the file at `path`.
fn give(
    project: &std::sync::Arc<dyn Project>,
    wire: &Wire,
    session: Option<&str>,
    said: &Value,
    path: String,
) {
    use base64::Engine as _;
    let request = said["requestId"].clone();
    let (wire, session) = (wire.clone(), session.map(str::to_owned));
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
            session.as_deref(),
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
pub(crate) fn stop(wire: &Wire, session: Option<&str>, request: &str) {
    wire.tell(
        session,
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
    let listen = || {
        tell("Runtime.enable", json!({}));
        tell("Network.enable", json!({ "maxPostDataSize": 0 }));
        // What is inside it: frames of other sites, and workers.
        tell(
            "Target.setAutoAttach",
            json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
        );
    };
    // What the project's files are asked for by, whatever asks.
    let project = known
        .project
        .is_some()
        .then(|| json!({ "urlPattern": format!("http://{}/*", crate::address::PROJECT) }));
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
        Some("page") if known.hiding && !info["openerId"].is_string() => {
            known.hiding = false;
            known.filmed = Some(Film {
                into: session.to_owned(),
                target: target.to_owned(),
                of: String::new(),
                began: Instant::now(),
            });
        }
        Some("page") => {
            known.opened += 1;
            let name = format!("{}-{}", known.called, known.opened);
            if known.tabs.len() >= MOST_TABS {
                known.news("a page opened one tab too many, which was closed".to_owned());
                wire.tell(None, "Target.closeTarget", json!({ "targetId": target }));
                return;
            }
            // One a page opened is told of, and gone to only when it is asked for.
            if info["openerId"].is_string() {
                known.news(format!("the page opened {name}"));
            }
            known.sessions.insert(
                session.to_owned(),
                Attached {
                    tab: name.clone(),
                    frame: target.to_owned(),
                    parent: None,
                },
            );
            known.tabs.push(Tab {
                name: name.clone(),
                target: target.to_owned(),
                session: session.to_owned(),
                address: info["url"].as_str().unwrap_or_default().to_owned(),
                title: tidy(info["title"].as_str().unwrap_or_default()),
                loading: HashSet::new(),
                references: References::default(),
                log: VecDeque::new(),
                log_read: 0,
                log_told: 0,
                asked: VecDeque::new(),
                asked_read: 0,
                failures_told: 0,
                errors: 0,
                failures: 0,
                dialog: None,
                broke: None,
                went: 0,
                view: VIEW,
                in_front: false,
                chooser: None,
            });
            // One a scripted page opened, or could, is in its reach.
            if !known.scripted.is_empty() {
                known.scripted.insert(name.clone());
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
            // Every page it goes to, its frames' among them, before it is asked for.
            let mut held: Vec<Value> = project.into_iter().collect();
            if known.sites.is_some() {
                held.push(json!({ "resourceType": "Document" }));
            }
            if !held.is_empty() {
                tell("Fetch.enable", json!({ "patterns": held }));
            }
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
                    },
                );
                tell("Page.enable", json!({}));
                tell("Log.enable", json!({}));
                tell(
                    "Page.setInterceptFileChooserDialog",
                    json!({ "enabled": true }),
                );
                if let Some(project) = project {
                    tell("Fetch.enable", json!({ "patterns": [project] }));
                }
                listen();
            }
        }
        Some("worker" | "shared_worker" | "service_worker") => {
            if let Some(project) = project {
                tell("Fetch.enable", json!({ "patterns": [project] }));
            }
        }
        _ => {}
    }
    tell("Runtime.runIfWaitingForDebugger", json!({}));
}

fn detached(known: &mut Known, said: &Value) {
    let Some(session) = said["sessionId"].as_str() else {
        return;
    };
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
        let gone = known.tabs.remove(at);
        known.scripted.remove(&gone.name);
        known.sessions.retain(|_, of| of.tab != gone.name);
        if known.here.as_deref() == Some(gone.name.as_str()) {
            known.here = known.tabs.last().map(|tab| tab.name.clone());
        }
    } else if let Some(tab) = known.tabs.iter_mut().find(|tab| tab.name == of.tab) {
        tab.references.forget(Some(session));
        tab.loading.remove(&of.frame);
    }
}

fn navigated(known: &mut Known, session: Option<&str>, frame: &Value) {
    let top = is_top(known, session, &frame["id"]);
    let Some(tab) = known.of(session) else { return };
    if top {
        let address = format!(
            "{}{}",
            frame["url"].as_str().unwrap_or_default(),
            frame["urlFragment"].as_str().unwrap_or_default()
        );
        tab.turned_to(&address);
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
    if let Some(host) = host_of(address) {
        known.hosts.insert(host);
    }
    known.asked += 1;
    let number = known.asked;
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
    tab.asked.push_back(Request {
        number,
        id: (
            said["requestId"].as_str().unwrap_or_default().to_owned(),
            session.to_owned(),
        ),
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
    if !(given_up || already) {
        tab.failures += 1;
    }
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
