//! What an agent may have done in a browser, one step after another.
//!
//! A step is named as the browser tools models are trained on name it, where they have
//! one, so that a model asks for it in the words it knows. Each is read whole before the
//! first is done: a list with one that cannot be is refused, and nothing of it is done.
//!
//! Each is written flat, one object with `do` and what that takes, so that one short
//! schema says them all; a word given to a step that has no use for it is refused rather
//! than passed over, since whoever wrote it expected something of it. Where a tool a model is
//! trained on has another word for the same thing, that word is taken too.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The most steps one list may have. **Provisional**: a form of a dozen fields with a
/// reading before and after.
pub const MOST_STEPS: usize = 50;

/// The longest one step may wait or hold a key, in seconds.
pub const MOST_SECONDS: f64 = 30.0;

/// The most files a page is given at once. **Provisional**.
pub const MOST_FILES: usize = 20;

/// The longest text a step may type. **Provisional**: a long comment; what is longer is
/// uploaded as a file.
pub const MOST_TEXT: usize = 100_000;

/// Where a step acts: an element, by the reference a reading gave it or by what it is called,
/// or a place in the view.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    /// An element.
    Element {
        /// Its reference, as `ref_12`, or what it is called, as `button "Save"`.
        reference: String,
    },
    /// A place, in the pixels of a screenshot from its top left.
    Place {
        /// Across.
        x: f64,
        /// Down.
        y: f64,
    },
}

/// Which way a page is scrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Way {
    /// Towards its top.
    Up,
    /// Towards its end.
    Down,
    /// Towards its left.
    Left,
    /// Towards its right.
    Right,
}

/// How much of a page a reading gives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Filter {
    /// What is in view.
    #[default]
    Visible,
    /// Of that, only what can be acted on.
    Interactive,
    /// The whole page, what is out of view too.
    All,
}

/// What a form's element is given.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Given {
    /// Whether a box is ticked.
    Ticked(bool),
    /// A number.
    Number(serde_json::Number),
    /// Words, or an option's.
    Words(String),
}

/// What a page is checked for. Every one named must hold.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    /// Words a person can read there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Words nobody can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_text: Option<String>,
    /// An element described as for `find`, by its role, its name or both: `button
    /// "Save"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element: Option<String>,
    /// One that is not there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_element: Option<String>,
    /// What the page's address holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// That the page has logged no error since it was opened.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_errors: bool,
    /// That none of its requests has failed since.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_failed_requests: bool,
    /// How long it may take to come true, in seconds; five where nothing is said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<f64>,
}

/// What a page is shown on, and how it is reached. What is not said is as it was at first: a
/// view of 1280 by 800, lit, in no hurry and with a connection.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Device {
    /// How wide the view is, in the page's own pixels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// And how tall.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// How many of a screen's pixels one of the page's is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale: Option<f64>,
    /// Whether it is laid out as on a telephone.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mobile: bool,
    /// Whether it is touched and not pointed at.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub touch: bool,
    /// Whether its person prefers dark.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dark: bool,
    /// Whether they prefer that little moves.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub reduced_motion: bool,
    /// Whether they prefer more contrast, or less.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contrast: Option<Contrast>,
    /// Whether their system puts its own few colours in place of the page's.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub forced_colors: bool,
    /// Whether it is laid out as for paper.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub print: bool,
    /// Their language and place, as `de-DE`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// Their time zone, as `Europe/Berlin`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// Where they are: how far north, and how far east.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<[f64; 2]>,
    /// Whether nothing is reached.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub offline: bool,
    /// How long anything takes to begin to come, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    /// How much comes in a second, in kilobits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down_kbps: Option<u32>,
    /// And how much goes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_kbps: Option<u32>,
    /// How many times slower its processor is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slowdown: Option<f64>,
    /// What its camera sees, a file of the project's, `.y4m`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub camera: Option<String>,
    /// What its microphone hears, one that is `.wav`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub microphone: Option<String>,
}

/// How much what is drawn stands out from what is behind it, as a person has set their system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Contrast {
    /// More.
    More,
    /// Less.
    Less,
}

/// What the agent's own pages are opened with from here on. What is not said is nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Prepared {
    /// A script run in each page before its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// Headers sent with all it asks its servers for.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// What is answered in a server's place, the first that fits.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<Answer>,
}

/// An answer given in a server's place.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Answer {
    /// Part of the address of what it is given for, `*` standing for anything.
    pub address: String,
    /// The method asked by, any where none is said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Its status; 200 where none is said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// What it holds: words, or JSON as it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<serde_json::Value>,
    /// Its headers.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// How long it takes to come, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_ms: Option<u32>,
    /// Whether nothing answers, as where a connection is lost.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fails: bool,
}

/// How grave a line of a page's log is, at the least.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gravity {
    /// Errors alone.
    Error,
    /// Warnings too.
    Warning,
}

/// What is recorded until it is saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recorded {
    /// What the tab shows, as a film.
    Video,
    /// What the browser does for it, and how long each thing takes.
    Trace,
}

/// What is kept as a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// What was recorded, which ends with this.
    Recorded(Recorded),
    /// The page as it would be printed.
    Pdf,
    /// The page and all it is made of, in one file.
    Page,
    /// A picture of the whole page.
    Picture,
    /// Everything its scripts hold in memory.
    Heap,
    /// A file the page gave, by its number.
    Download(usize),
    /// What a request was answered with, by its number.
    Response(u64),
}

impl std::str::FromStr for Kept {
    type Err = String;

    fn from_str(what: &str) -> Result<Self, String> {
        let numbered = |word: &str| what.strip_prefix(word)?.parse().ok();
        Ok(match what {
            "video" => Self::Recorded(Recorded::Video),
            "trace" => Self::Recorded(Recorded::Trace),
            "pdf" => Self::Pdf,
            "page" => Self::Page,
            "picture" => Self::Picture,
            "heap" => Self::Heap,
            _ => numbered("download-")
                .and_then(|number| usize::try_from(number).ok())
                .map(Self::Download)
                .or_else(|| numbered("request-").map(Self::Response))
                .ok_or_else(|| {
                    format!(
                        "{what:?} is nothing to save: pdf, page, picture, heap, video or trace \
                         once recorded, download-1 or request-12"
                    )
                })?,
        })
    }
}

/// One step.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Go where a link leads.
    Follow {
        /// The link, by its reference or what it is called.
        reference: String,
    },
    /// Have the agent's own pages opened with something of its own.
    Prepare {
        /// What.
        with: Prepared,
    },
    /// Forget what sites keep in the tab: their cookies and all else they stored.
    Clear {},
    /// Look the page over for what keeps people from using it.
    Audit {},
    /// Open a file of the agent's project.
    OpenFile {
        /// Where in the project.
        path: String,
    },
    /// Run a script in the page, as the page's own would run.
    JavascriptExec {
        /// It. What its last expression comes to is told.
        code: String,
    },
    /// Give a page files, as a person who chose them or dropped them there would.
    FileUpload {
        /// The element that takes them; the one that asked, where nothing is said.
        reference: Option<String>,
        /// Which: of the project as it is asked for, and then of the browser's own folder.
        paths: Vec<String>,
    },
    /// Have the tab be on another kind of device.
    Emulate {
        /// Which.
        device: Device,
    },
    /// Load an extension of the project's.
    LoadExtension {
        /// Its folder: of the project as it is asked for, and then the browser's own.
        path: String,
    },
    /// Begin to record.
    Record {
        /// What.
        what: Recorded,
    },
    /// Keep something as a file.
    Save {
        /// What.
        what: Kept,
        /// What to call it.
        name: Option<String>,
    },
    /// Go to an address, or `back`, `forward` or `reload`.
    Navigate {
        /// Which.
        url: String,
    },
    /// Open a tab and go on in it.
    NewTab {
        /// Where it goes, if anywhere yet.
        url: Option<String>,
        /// Whose, where it is another person's than the first tab's: who share nothing sites
        /// keep.
        person: Option<String>,
    },
    /// Go on in another tab.
    SwitchTab {
        /// Its name, as `tab-2`.
        tab: String,
    },
    /// Close one, this one where none is named.
    CloseTab {
        /// Its name.
        tab: Option<String>,
    },
    /// Say which are open.
    ListTabs {},
    /// Read the page as its elements, each with a reference to act on it by.
    ReadPage {
        /// How much of it.
        filter: Filter,
        /// Only what is inside this element.
        reference: Option<String>,
        /// How far down among the elements.
        depth: Option<u32>,
    },
    /// Find elements by a description of them.
    Find {
        /// What is looked for.
        query: String,
    },
    /// Read the words a person sees there, without the elements.
    GetPageText {},
    /// A picture of the view.
    Screenshot {
        /// Of the whole page, however long.
        whole: bool,
        /// Of this element alone.
        reference: Option<String>,
    },
    /// A picture of part of it, made larger.
    Zoom {
        /// Its left, top, right and bottom, in the pixels of a screenshot.
        region: [f64; 4],
    },
    /// What the page logged since it was last read.
    ReadConsole {
        /// From this line on, whether it was read or not; from the first unread where none is
        /// said.
        after: Option<u64>,
        /// Only what is as grave.
        level: Option<Gravity>,
    },
    /// What it asked for since that was last read, and what became of each.
    ReadNetwork {
        /// All of this one, by its number: what was sent and what it was answered with.
        body: Option<u64>,
        /// From the one after this on, whether it was read or not.
        after: Option<u64>,
        /// Only those whose address holds this.
        address: Option<String>,
    },
    /// Press the left button.
    LeftClick {
        /// Where.
        at: Target,
        /// The keys held meanwhile, as `ctrl+shift`.
        modifiers: Option<String>,
    },
    /// Press the right one.
    RightClick {
        /// Where.
        at: Target,
    },
    /// Press the middle one.
    MiddleClick {
        /// Where.
        at: Target,
    },
    /// Press the left one twice.
    DoubleClick {
        /// Where.
        at: Target,
    },
    /// Three times, which picks out a line.
    TripleClick {
        /// Where.
        at: Target,
    },
    /// Hold the pointer there.
    Hover {
        /// Where.
        at: Target,
    },
    /// Press at one place, move to another and let go.
    LeftClickDrag {
        /// From where.
        from: Target,
        /// To where.
        to: Target,
    },
    /// Press the left button and hold it.
    LeftMouseDown {
        /// Where.
        at: Target,
    },
    /// Let it go.
    LeftMouseUp {
        /// Where.
        at: Target,
    },
    /// Move the pointer.
    MouseMove {
        /// To where.
        at: Target,
    },
    /// Turn the wheel.
    Scroll {
        /// Which way.
        way: Way,
        /// By how many notches, one to a hundred; three where nothing is said.
        amount: Option<u32>,
        /// Where the pointer is, the middle of the view where nothing is said.
        at: Option<Target>,
    },
    /// Bring an element into view.
    ScrollTo {
        /// Its reference.
        reference: String,
    },
    /// Type words where the page's cursor is.
    Type {
        /// The words.
        text: String,
        /// Where, pressed first; where the cursor is, where nothing is said.
        at: Option<Target>,
        /// Whether Enter is pressed after.
        enter: bool,
    },
    /// Press a key, a chord as `ctrl+a`, or several with a space between.
    Key {
        /// Which.
        keys: String,
        /// How often, one to a hundred.
        repeat: Option<u32>,
    },
    /// Hold one.
    HoldKey {
        /// Which.
        keys: String,
        /// For how long.
        seconds: f64,
    },
    /// Give a form's element what it is to hold.
    FormInput {
        /// Its reference.
        reference: String,
        /// What: words, a number, or whether it is ticked.
        value: Given,
    },
    /// Wait: so long, or until words or an element are there, or gone.
    Wait {
        /// For how long, or for how long at most.
        seconds: Option<f64>,
        /// What for.
        until: Option<Expected>,
    },
    /// Answer what the page asks in a box of the browser's own.
    AnswerDialog {
        /// Yes or no.
        accept: bool,
        /// The words it asks for.
        text: Option<String>,
    },
    /// Check the page.
    Expect(Expected),
}

/// A step as it is written: `do`, and what that takes.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Written {
    #[serde(rename = "do")]
    step: Option<String>,
    url: Option<String>,
    #[serde(alias = "tab_id")]
    tab: Option<String>,
    target: Option<Pointed>,
    from: Option<Pointed>,
    to_element: Option<String>,
    person: Option<String>,
    after: Option<u64>,
    level: Option<Gravity>,
    enter: Option<bool>,
    with: Option<Prepared>,
    filter: Option<Filter>,
    #[serde(rename = "ref")]
    reference: Option<String>,
    x: Option<f64>,
    y: Option<f64>,
    to_ref: Option<String>,
    to_x: Option<f64>,
    to_y: Option<f64>,
    depth: Option<u32>,
    query: Option<String>,
    whole: Option<bool>,
    region: Option<[f64; 4]>,
    body: Option<u64>,
    modifiers: Option<String>,
    #[serde(alias = "scroll_direction")]
    way: Option<Way>,
    #[serde(alias = "scroll_amount")]
    amount: Option<u32>,
    text: Option<String>,
    keys: Option<String>,
    repeat: Option<u32>,
    #[serde(alias = "duration")]
    seconds: Option<f64>,
    value: Option<Given>,
    until: Option<Expected>,
    accept: Option<bool>,
    no_text: Option<String>,
    element: Option<String>,
    no_element: Option<String>,
    address: Option<String>,
    no_errors: Option<bool>,
    no_failed_requests: Option<bool>,
    within: Option<f64>,
    path: Option<String>,
    paths: Option<Vec<String>>,
    code: Option<String>,
    device: Option<Device>,
    what: Option<String>,
    name: Option<String>,
}

/// Where a step acts, as other tools have it written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Pointed {
    /// `ref` or `coordinate`, which what is beside it says already.
    #[serde(rename = "type")]
    #[allow(dead_code)]
    kind: Option<String>,
    #[serde(rename = "ref")]
    reference: Option<String>,
    element: Option<String>,
    x: Option<f64>,
    y: Option<f64>,
}

fn needed<T>(given: Option<T>, name: &str) -> Result<T, String> {
    given.ok_or_else(|| format!("it needs `{name}`"))
}

fn target(
    reference: Option<String>,
    x: Option<f64>,
    y: Option<f64>,
) -> Result<Option<Target>, String> {
    match (reference, x, y) {
        (Some(reference), None, None) => Ok(Some(Target::Element { reference })),
        (None, Some(x), Some(y)) => Ok(Some(Target::Place { x, y })),
        (None, None, None) => Ok(None),
        _ => Err("where it acts is a `ref`, an `element` or an `x` and a `y`".to_owned()),
    }
}

/// The one of an element's `reference` and what it is called, `element`, that was given.
fn which(reference: Option<String>, element: Option<String>) -> Result<Option<String>, String> {
    match (reference, element) {
        (Some(_), Some(_)) => Err("a `ref` or an `element` says which, not both".to_owned()),
        (one, other) => Ok(one.or(other)),
    }
}

impl Written {
    /// The element it names, by its reference or what it is called.
    fn element(&mut self) -> Result<Option<String>, String> {
        let pointed = self.target.take().unwrap_or_default();
        if pointed.x.is_some() || pointed.y.is_some() {
            return Err("it is done to an element, by its `ref` or `element`".to_owned());
        }
        which(
            self.reference.take().or(pointed.reference),
            self.element.take().or(pointed.element),
        )
    }

    fn an_element(&mut self) -> Result<String, String> {
        self.element()?
            .ok_or_else(|| "it needs a `ref` or an `element`".to_owned())
    }

    fn at(&mut self) -> Result<Option<Target>, String> {
        let pointed = self.target.take().unwrap_or_default();
        target(
            which(
                self.reference.take().or(pointed.reference),
                self.element.take().or(pointed.element),
            )?,
            self.x.take().or(pointed.x),
            self.y.take().or(pointed.y),
        )
    }

    fn at_one(&mut self) -> Result<Target, String> {
        self.at()?
            .ok_or_else(|| "it needs a `ref`, an `element`, or an `x` and a `y`".to_owned())
    }

    /// From where and to where something is dragged: other tools say `from` and `target`.
    fn dragged(&mut self) -> Result<(Target, Target), String> {
        let to_one = "it needs a `to_ref`, a `to_element`, or a `to_x` and a `to_y`";
        let point = |pointed: Pointed| {
            target(
                which(pointed.reference, pointed.element)?,
                pointed.x,
                pointed.y,
            )
        };
        if let Some(from) = self.from.take() {
            let from = point(from)?.ok_or("`from` says where it is taken")?;
            let to = self.target.take().map(point).transpose()?.flatten();
            return Ok((from, to.ok_or("`target` says where it is let go")?));
        }
        let from = self.at_one()?;
        let to = target(
            which(self.to_ref.take(), self.to_element.take())?,
            self.to_x.take(),
            self.to_y.take(),
        )?;
        Ok((from, to.ok_or(to_one)?))
    }

    fn expected(&mut self) -> Expected {
        Expected {
            text: self.text.take(),
            no_text: self.no_text.take(),
            element: self.element.take(),
            no_element: self.no_element.take(),
            address: self.address.take(),
            no_errors: self.no_errors.take().unwrap_or(false),
            no_failed_requests: self.no_failed_requests.take().unwrap_or(false),
            within: self.within.take(),
        }
    }

    /// The step it is, each word of it used.
    fn step(mut self) -> Result<Step, String> {
        let named = needed(self.step.take(), "do")?;
        let step = match named.as_str() {
            "open_file" => Step::OpenFile {
                path: needed(self.path.take(), "path")?,
            },
            "javascript_exec" => Step::JavascriptExec {
                code: needed(self.code.take().or_else(|| self.text.take()), "code")?,
            },
            "prepare" => Step::Prepare {
                with: needed(self.with.take(), "with")?,
            },
            "clear" => Step::Clear {},
            "audit" => Step::Audit {},
            "file_upload" => Step::FileUpload {
                reference: self.element()?,
                paths: needed(self.paths.take(), "paths")?,
            },
            "emulate" => Step::Emulate {
                device: needed(self.device.take(), "device")?,
            },
            "load_extension" => Step::LoadExtension {
                path: needed(self.path.take(), "path")?,
            },
            "record" => Step::Record {
                what: match needed(self.what.take(), "what")?.as_str() {
                    "video" => Recorded::Video,
                    "trace" => Recorded::Trace,
                    _ => return Err("what is recorded is video or trace".to_owned()),
                },
            },
            "save" => Step::Save {
                what: needed(self.what.take(), "what")?.parse()?,
                name: self.name.take(),
            },
            "navigate" => match self.element()? {
                Some(reference) => Step::Follow { reference },
                None => Step::Navigate {
                    url: needed(self.url.take(), "url")?,
                },
            },
            "new_tab" => Step::NewTab {
                url: self.url.take(),
                person: self.person.take(),
            },
            "switch_tab" => Step::SwitchTab {
                tab: needed(self.tab.take(), "tab")?,
            },
            "close_tab" => Step::CloseTab {
                tab: self.tab.take(),
            },
            "list_tabs" => Step::ListTabs {},
            "read_page" => Step::ReadPage {
                filter: self.filter.take().unwrap_or_default(),
                reference: self.element()?,
                depth: self.depth.take(),
            },
            "find" => Step::Find {
                query: needed(self.query.take(), "query")?,
            },
            "get_page_text" => Step::GetPageText {},
            "screenshot" => Step::Screenshot {
                whole: self.whole.take().unwrap_or(false),
                reference: self.element()?,
            },
            "zoom" => Step::Zoom {
                region: needed(self.region.take(), "region")?,
            },
            "read_console" => Step::ReadConsole {
                after: self.after.take(),
                level: self.level.take(),
            },
            "read_network" => Step::ReadNetwork {
                body: self.body.take(),
                after: self.after.take(),
                address: self.address.take(),
            },
            "left_click" => Step::LeftClick {
                at: self.at_one()?,
                modifiers: self.modifiers.take(),
            },
            "right_click" => Step::RightClick { at: self.at_one()? },
            "middle_click" => Step::MiddleClick { at: self.at_one()? },
            "double_click" => Step::DoubleClick { at: self.at_one()? },
            "triple_click" => Step::TripleClick { at: self.at_one()? },
            "hover" => Step::Hover { at: self.at_one()? },
            "left_click_drag" => {
                let (from, to) = self.dragged()?;
                Step::LeftClickDrag { from, to }
            }
            "left_mouse_down" => Step::LeftMouseDown { at: self.at_one()? },
            "left_mouse_up" => Step::LeftMouseUp { at: self.at_one()? },
            "mouse_move" => Step::MouseMove { at: self.at_one()? },
            "scroll" => Step::Scroll {
                way: needed(self.way.take(), "way")?,
                amount: self.amount.take(),
                at: self.at()?,
            },
            "scroll_to" => Step::ScrollTo {
                reference: self.an_element()?,
            },
            "type" => Step::Type {
                text: needed(self.text.take(), "text")?,
                at: self.at()?,
                enter: self.enter.take().unwrap_or(false),
            },
            "key" => Step::Key {
                keys: needed(self.keys.take().or_else(|| self.text.take()), "keys")?,
                repeat: self.repeat.take(),
            },
            "hold_key" => Step::HoldKey {
                keys: needed(self.keys.take().or_else(|| self.text.take()), "keys")?,
                seconds: needed(self.seconds.take(), "seconds")?,
            },
            "form_input" => Step::FormInput {
                reference: self.an_element()?,
                value: needed(self.value.take(), "value")?,
            },
            "wait" => Step::Wait {
                seconds: self.seconds.take(),
                until: self.until.take(),
            },
            "answer_dialog" => Step::AnswerDialog {
                accept: needed(self.accept.take(), "accept")?,
                text: self.text.take(),
            },
            "expect" => Step::Expect(self.expected()),
            _ => {
                return Err(format!(
                    "{named:?} is no step; the steps are {}",
                    NAMES.join(", ")
                ));
            }
        };
        match self.left() {
            Some("tab") => Err(format!(
                "`{named}` takes no `tab`: switch_tab goes to one, and what follows is done there"
            )),
            Some(word) => Err(format!("`{named}` takes no `{word}`")),
            None => Ok(step),
        }
    }

    /// The first word nothing was made of.
    fn left(&self) -> Option<&'static str> {
        [
            (self.url.is_some(), "url"),
            (self.tab.is_some(), "tab"),
            (self.filter.is_some(), "filter"),
            (self.reference.is_some(), "ref"),
            (self.x.is_some(), "x"),
            (self.y.is_some(), "y"),
            (self.to_ref.is_some(), "to_ref"),
            (self.to_x.is_some(), "to_x"),
            (self.to_y.is_some(), "to_y"),
            (self.depth.is_some(), "depth"),
            (self.query.is_some(), "query"),
            (self.whole.is_some(), "whole"),
            (self.region.is_some(), "region"),
            (self.body.is_some(), "body"),
            (self.modifiers.is_some(), "modifiers"),
            (self.way.is_some(), "way"),
            (self.amount.is_some(), "amount"),
            (self.text.is_some(), "text"),
            (self.keys.is_some(), "keys"),
            (self.repeat.is_some(), "repeat"),
            (self.seconds.is_some(), "seconds"),
            (self.value.is_some(), "value"),
            (self.until.is_some(), "until"),
            (self.accept.is_some(), "accept"),
            (self.no_text.is_some(), "no_text"),
            (self.element.is_some(), "element"),
            (self.no_element.is_some(), "no_element"),
            (self.address.is_some(), "address"),
            (self.no_errors.is_some(), "no_errors"),
            (self.no_failed_requests.is_some(), "no_failed_requests"),
            (self.within.is_some(), "within"),
            (self.path.is_some(), "path"),
            (self.paths.is_some(), "paths"),
            (self.code.is_some(), "code"),
            (self.device.is_some(), "device"),
            (self.what.is_some(), "what"),
            (self.name.is_some(), "name"),
            (self.target.is_some(), "target"),
            (self.from.is_some(), "from"),
            (self.to_element.is_some(), "to_element"),
            (self.person.is_some(), "person"),
            (self.after.is_some(), "after"),
            (self.level.is_some(), "level"),
            (self.enter.is_some(), "enter"),
            (self.with.is_some(), "with"),
        ]
        .into_iter()
        .find_map(|(left, name)| left.then_some(name))
    }
}

/// Every step's name.
pub const NAMES: [&str; 41] = [
    "navigate",
    "open_file",
    "new_tab",
    "switch_tab",
    "close_tab",
    "list_tabs",
    "read_page",
    "find",
    "get_page_text",
    "screenshot",
    "zoom",
    "read_console",
    "read_network",
    "left_click",
    "right_click",
    "middle_click",
    "double_click",
    "triple_click",
    "hover",
    "left_click_drag",
    "left_mouse_down",
    "left_mouse_up",
    "mouse_move",
    "scroll",
    "scroll_to",
    "type",
    "key",
    "hold_key",
    "form_input",
    "wait",
    "answer_dialog",
    "expect",
    "javascript_exec",
    "file_upload",
    "save",
    "record",
    "emulate",
    "load_extension",
    "prepare",
    "clear",
    "audit",
];

/// Whether the step called `name` acts on a page ([`Step::acts`]).
#[must_use]
pub fn acts(name: &str) -> bool {
    matches!(
        name,
        "left_click"
            | "right_click"
            | "middle_click"
            | "double_click"
            | "triple_click"
            | "left_click_drag"
            | "left_mouse_down"
            | "left_mouse_up"
            | "type"
            | "key"
            | "hold_key"
            | "form_input"
            | "answer_dialog"
            | "javascript_exec"
            | "file_upload"
            | "load_extension"
            | "prepare"
            | "clear"
    )
}

/// Why a list of steps is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("step {at}: {why}")]
pub struct Refused {
    /// Which, the first being 1; the list itself where it is 0.
    pub at: usize,
    /// Why.
    pub why: String,
}

impl Step {
    /// Its name, as it is asked for by.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Navigate { .. } | Self::Follow { .. } => "navigate",
            Self::Prepare { .. } => "prepare",
            Self::Clear {} => "clear",
            Self::Audit {} => "audit",
            Self::OpenFile { .. } => "open_file",
            Self::JavascriptExec { .. } => "javascript_exec",
            Self::FileUpload { .. } => "file_upload",
            Self::Emulate { .. } => "emulate",
            Self::LoadExtension { .. } => "load_extension",
            Self::Record { .. } => "record",
            Self::Save { .. } => "save",
            Self::NewTab { .. } => "new_tab",
            Self::SwitchTab { .. } => "switch_tab",
            Self::CloseTab { .. } => "close_tab",
            Self::ListTabs {} => "list_tabs",
            Self::ReadPage { .. } => "read_page",
            Self::Find { .. } => "find",
            Self::GetPageText {} => "get_page_text",
            Self::Screenshot { .. } => "screenshot",
            Self::Zoom { .. } => "zoom",
            Self::ReadConsole { .. } => "read_console",
            Self::ReadNetwork { .. } => "read_network",
            Self::LeftClick { .. } => "left_click",
            Self::RightClick { .. } => "right_click",
            Self::MiddleClick { .. } => "middle_click",
            Self::DoubleClick { .. } => "double_click",
            Self::TripleClick { .. } => "triple_click",
            Self::Hover { .. } => "hover",
            Self::LeftClickDrag { .. } => "left_click_drag",
            Self::LeftMouseDown { .. } => "left_mouse_down",
            Self::LeftMouseUp { .. } => "left_mouse_up",
            Self::MouseMove { .. } => "mouse_move",
            Self::Scroll { .. } => "scroll",
            Self::ScrollTo { .. } => "scroll_to",
            Self::Type { .. } => "type",
            Self::Key { .. } => "key",
            Self::HoldKey { .. } => "hold_key",
            Self::FormInput { .. } => "form_input",
            Self::Wait { .. } => "wait",
            Self::AnswerDialog { .. } => "answer_dialog",
            Self::Expect(_) => "expect",
        }
    }

    /// Whether it acts on a page, so that what a site does of it cannot be undone or
    /// done again unseen. Going to a page and reading it does not.
    #[must_use]
    pub fn acts(&self) -> bool {
        acts(self.name())
    }

    /// Whether it tells a page anything, by which something could be told to whoever made it: what
    /// acts on it, and where the pointer is, how far it is scrolled and what it is shown on.
    #[must_use]
    pub fn tells(&self) -> bool {
        self.acts()
            || matches!(
                self,
                Self::Hover { .. }
                    | Self::MouseMove { .. }
                    | Self::Scroll { .. }
                    | Self::ScrollTo { .. }
                    | Self::Emulate { .. }
            )
    }

    fn check(&self) -> Result<(), String> {
        let seconds = |seconds: f64| {
            if (0.0..=MOST_SECONDS).contains(&seconds) {
                Ok(())
            } else {
                Err(format!("0 to {MOST_SECONDS} seconds"))
            }
        };
        let expected = |expected: &Expected| {
            if *expected
                == (Expected {
                    within: expected.within,
                    ..Expected::default()
                })
            {
                return Err("name what is to hold: text, element, no_errors or another".into());
            }
            for element in [&expected.element, &expected.no_element]
                .into_iter()
                .flatten()
            {
                crate::reading::Described::read(element)?;
            }
            expected.within.map_or(Ok(()), seconds)
        };
        let times = |times: Option<u32>| match times {
            Some(0 | 101..) => Err("1 to 100 times".to_owned()),
            _ => Ok(()),
        };
        match self {
            Self::JavascriptExec { code } if code.trim().is_empty() || code.len() > MOST_TEXT => {
                Err(format!("a script is 1 to {MOST_TEXT} bytes"))
            }
            Self::FileUpload { paths, .. } if paths.is_empty() || paths.len() > MOST_FILES => {
                Err(format!("1 to {MOST_FILES} files are given at once"))
            }
            Self::Emulate { device } => device.check(),
            Self::Prepare { with } => with.check(),
            Self::Screenshot {
                whole: true,
                reference: Some(_),
            } => Err("a picture is of the whole page or of one element".to_owned()),
            Self::NewTab {
                person: Some(person),
                ..
            } if person.is_empty() || person.len() > 40 || person.chars().any(char::is_control) => {
                Err("`person` is a short name for who the tab is another's".to_owned())
            }
            Self::Save {
                name: Some(name), ..
            } if name.is_empty()
                || name.len() > 200
                || name.starts_with('.')
                || name.contains(['/', '\\'])
                || name.chars().any(char::is_control) =>
            {
                Err("a file's name is one name, and no path".to_owned())
            }
            Self::Type { text, .. } if text.len() > MOST_TEXT => {
                Err(format!("at most {MOST_TEXT} bytes are typed at once"))
            }
            Self::Key { keys, repeat } => {
                crate::keys::read(keys)?;
                times(*repeat)
            }
            Self::HoldKey {
                keys,
                seconds: long,
            } => {
                crate::keys::read(keys)?;
                seconds(*long)
            }
            Self::LeftClick {
                modifiers: Some(held),
                ..
            } => crate::keys::modifiers(held).map(|_| ()),
            Self::Scroll { amount, .. } => times(*amount),
            Self::Wait {
                seconds: None,
                until: None,
            } => Err("give `seconds`, `until` or both".to_owned()),
            Self::Wait {
                seconds: long,
                until,
            } => {
                long.map_or(Ok(()), seconds)?;
                until.as_ref().map_or(Ok(()), expected)
            }
            Self::Expect(what) => expected(what),
            Self::Zoom {
                region: [left, top, right, bottom],
            } if !(right > left && bottom > top) => {
                Err("a region is its left, top, right and bottom".to_owned())
            }
            _ => Ok(()),
        }
    }
}

impl Device {
    fn check(&self) -> Result<(), String> {
        let within = |name: &str, given: Option<f64>, least: f64, most: f64| match given {
            Some(given) if !(least..=most).contains(&given) => {
                Err(format!("`{name}` is from {least} to {most}"))
            }
            _ => Ok(()),
        };
        within("width", self.width.map(f64::from), 100.0, 4_000.0)?;
        within("height", self.height.map(f64::from), 100.0, 4_000.0)?;
        within("scale", self.scale, 0.5, 4.0)?;
        within("latency_ms", self.latency_ms.map(f64::from), 0.0, 60_000.0)?;
        within(
            "down_kbps",
            self.down_kbps.map(f64::from),
            1.0,
            10_000_000.0,
        )?;
        within("up_kbps", self.up_kbps.map(f64::from), 1.0, 10_000_000.0)?;
        within("slowdown", self.slowdown, 1.0, 100.0)?;
        if let Some([north, east]) = self.position {
            within("position", Some(north), -90.0, 90.0)?;
            within("position", Some(east), -180.0, 180.0)?;
        }
        if self
            .locale
            .as_deref()
            .is_some_and(|locale| !is_a_language_and_place(locale))
        {
            return Err("`locale` is a language and its place, as de-DE".to_owned());
        }
        for (name, file, ending) in [
            ("camera", &self.camera, ".y4m"),
            ("microphone", &self.microphone, ".wav"),
        ] {
            if file.as_deref().is_some_and(|file| !file.ends_with(ending)) {
                return Err(format!(
                    "`{name}` is a file whose name ends in {ending}; ffmpeg makes one of another"
                ));
            }
        }
        Ok(())
    }
}

/// The most answers given in servers' places at once. **Provisional**.
pub const MOST_ANSWERS: usize = 50;

impl Prepared {
    fn check(&self) -> Result<(), String> {
        let is_a_header = |(name, value): (&String, &String)| {
            !name.is_empty()
                && (name.bytes()).all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && !value.chars().any(char::is_control)
        };
        if self
            .script
            .as_ref()
            .is_some_and(|script| script.len() > MOST_TEXT)
        {
            return Err(format!("a script is 1 to {MOST_TEXT} bytes"));
        }
        if self.answers.len() > MOST_ANSWERS {
            return Err(format!("at most {MOST_ANSWERS} answers"));
        }
        let headers = self.headers.iter();
        if !(headers.chain(self.answers.iter().flat_map(|answer| &answer.headers))).all(is_a_header)
        {
            return Err("a header is a name and words on one line".to_owned());
        }
        for answer in &self.answers {
            if answer.address.trim().is_empty() {
                return Err("an answer needs the `address` it is given for".to_owned());
            }
            if answer
                .status
                .is_some_and(|status| !(200..=599).contains(&status))
            {
                return Err("a `status` is from 200 to 599".to_owned());
            }
            if answer.after_ms.is_some_and(|after| after > 60_000) {
                return Err("`after_ms` is at most 60000".to_owned());
            }
        }
        Ok(())
    }
}

impl Answer {
    /// Whether it is given for what is asked at `address` by `method`.
    #[must_use]
    pub fn is_for(&self, method: &str, address: &str) -> bool {
        (self.method.as_deref()).is_none_or(|by| by.eq_ignore_ascii_case(method))
            && holds(address, &self.address)
    }
}

/// Whether `address` holds `part`, a `*` in it standing for anything.
#[must_use]
pub fn holds(address: &str, part: &str) -> bool {
    let mut rest = address;
    for piece in part.split('*') {
        match rest.find(piece) {
            Some(at) => rest = &rest[at + piece.len()..],
            None => return false,
        }
    }
    true
}

/// Whether `locale` is a language, how it is written and where, and nothing more, which would tell
/// whoever is asked of anything at all.
fn is_a_language_and_place(locale: &str) -> bool {
    let mut parts = locale.split('-');
    let letters = |part: &str, long: std::ops::RangeInclusive<usize>| {
        long.contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphabetic())
    };
    let language = parts.next().is_some_and(|part| letters(part, 2..=3));
    let mut rest: Vec<&str> = parts.collect();
    if rest.first().is_some_and(|part| letters(part, 4..=4)) {
        rest.remove(0);
    }
    language
        && match rest.as_slice() {
            [] => true,
            [place] => {
                letters(place, 2..=2)
                    || place.len() == 3 && place.bytes().all(|b| b.is_ascii_digit())
            }
            _ => false,
        }
}

impl Expected {
    /// How long it may take to come true.
    #[must_use]
    pub fn patience(&self) -> Duration {
        Duration::from_secs_f64(self.within.unwrap_or(5.0).clamp(0.0, MOST_SECONDS))
    }
}

/// Read `steps`, each checked.
///
/// # Errors
///
/// The first that cannot be done as it is written, and why.
pub fn read(steps: &[serde_json::Value]) -> Result<Vec<Step>, Refused> {
    let refused = |at: usize, why: String| Refused { at, why };
    if steps.is_empty() || steps.len() > MOST_STEPS {
        return Err(refused(0, format!("a list has 1 to {MOST_STEPS} steps")));
    }
    steps
        .iter()
        .enumerate()
        .map(|(before, step)| {
            let at = before + 1;
            let written: Written =
                serde_json::from_value(step.clone()).map_err(|e| refused(at, e.to_string()))?;
            let step = written.step().map_err(|why| refused(at, why))?;
            step.check().map_err(|why| refused(at, why))?;
            Ok(step)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // A list is read whole before anything of it is done, and what is wrong with one is
    // said of that one.
    #[test]
    fn a_list_with_a_step_that_cannot_be_is_refused_whole_naming_it() {
        let good = [
            json!({ "do": "navigate", "url": "localhost:3000" }),
            json!({ "do": "read_page", "filter": "interactive" }),
            json!({ "do": "left_click", "ref": "ref_3" }),
            json!({ "do": "left_click", "x": 10, "y": 20.5, "modifiers": "ctrl+shift" }),
            json!({ "do": "form_input", "ref": "ref_4", "value": true }),
            json!({ "do": "key", "keys": "ctrl+a Delete" }),
            json!({ "do": "wait", "until": { "text": "Saved" }, "seconds": 10 }),
            json!({ "do": "expect", "no_errors": true, "element": "button \"Save\"" }),
        ];
        let read_all = read(&good).unwrap();
        assert_eq!(read_all.len(), good.len());
        assert_eq!(
            read_all.iter().map(Step::name).collect::<Vec<_>>()[..3],
            ["navigate", "read_page", "left_click"]
        );
        for (wrong, why) in [
            (json!({ "do": "fly" }), "is no step; the steps are navigate"),
            (json!({ "url": "localhost" }), "needs `do`"),
            (json!({ "do": "navigate" }), "needs `url`"),
            (json!({ "do": "left_click" }), "needs a `ref`, an `element`"),
            (
                json!({ "do": "left_click", "ref": "ref_1", "element": "Save" }),
                "not both",
            ),
            (
                json!({ "do": "left_click", "ref": "ref_1", "tab_id": "tab-2" }),
                "switch_tab goes to one",
            ),
            (
                json!({ "do": "prepare", "with": { "answers": [{ "status": 500 }] } }),
                "needs the `address`",
            ),
            (
                json!({ "do": "prepare", "with": { "headers": { "a b": "c" } } }),
                "a header is",
            ),
            (
                json!({ "do": "screenshot", "whole": true, "ref": "ref_1" }),
                "of one element",
            ),
            (
                json!({ "do": "left_click", "ref": "ref_1", "x": 3 }),
                "a `ref`, an `element`",
            ),
            (
                json!({ "do": "left_click", "ref": "ref_1", "text": "a" }),
                "takes no `text`",
            ),
            (json!({ "do": "expect" }), "name what is to hold"),
            (json!({ "do": "expect", "txt": "a" }), "unknown field"),
            (json!({ "do": "wait" }), "give `seconds`"),
            (json!({ "do": "wait", "seconds": 31 }), "0 to 30 seconds"),
            (
                json!({ "do": "key", "keys": "Enter", "repeat": 0 }),
                "1 to 100",
            ),
            (json!({ "do": "key", "keys": "Retrun" }), "Retrun"),
            (
                json!({ "do": "zoom", "region": [5, 5, 5, 9] }),
                "a region is",
            ),
            (json!({ "do": "save", "what": "all" }), "nothing to save"),
            (
                json!({ "do": "save", "what": "pdf", "name": "../a.pdf" }),
                "no path",
            ),
            (
                json!({ "do": "emulate", "device": { "camera": "a.mp4" } }),
                "ends in .y4m",
            ),
            (
                json!({ "do": "emulate", "device": { "width": 9 } }),
                "from 100",
            ),
            (json!({ "do": "file_upload", "paths": [] }), "1 to 20 files"),
            (
                json!({ "do": "emulate", "device": { "locale": "en-x-secretab" } }),
                "a language and its place",
            ),
            (
                json!({ "do": "expect", "element": "checkbox \"Agree\", ticked" }),
                "as read_page tells them",
            ),
        ] {
            let refused = read(&[good[0].clone(), wrong.clone()]).unwrap_err();
            assert_eq!(refused.at, 2, "{wrong}");
            assert!(refused.why.contains(why), "{wrong}: {refused}");
        }
        assert_eq!(read(&[]).unwrap_err().at, 0);
    }

    // Every step there is can be asked for, by the name it says of itself.
    #[test]
    fn every_name_is_a_steps() {
        for name in NAMES {
            let mut whole = json!({ "do": name });
            let step = loop {
                match read(&[whole.clone()]) {
                    Ok(steps) => break steps[0].clone(),
                    // Given what it says it needs, one word at a time.
                    Err(refused) => {
                        let (word, value) = [
                            ("needs a `ref`", ("ref", json!("ref_1"))),
                            ("`with`", ("with", json!({}))),
                            ("`url`", ("url", json!("a.example"))),
                            ("`tab`", ("tab", json!("tab-1"))),
                            ("`query`", ("query", json!("a"))),
                            ("`region`", ("region", json!([0, 0, 1, 1]))),
                            ("a `to_ref`", ("to_ref", json!("ref_2"))),
                            ("`way`", ("way", json!("up"))),
                            ("`ref`", ("ref", json!("ref_1"))),
                            ("`text`", ("text", json!("a"))),
                            ("`keys`", ("keys", json!("a"))),
                            ("`value`", ("value", json!("a"))),
                            ("`accept`", ("accept", json!(true))),
                            ("`seconds`", ("seconds", json!(1))),
                            ("name what", ("no_errors", json!(true))),
                            ("`path`", ("path", json!("a.html"))),
                            ("`paths`", ("paths", json!(["a.html"]))),
                            ("`code`", ("code", json!("1"))),
                            ("`device`", ("device", json!({}))),
                            ("`what`", ("what", json!("video"))),
                        ]
                        .into_iter()
                        .find(|(says, _)| refused.why.contains(says))
                        .unwrap_or_else(|| panic!("{name}: {refused}"))
                        .1;
                        assert!(whole.get(word).is_none(), "{name}: {refused}");
                        whole[word] = value;
                    }
                }
            };
            assert_eq!(step.name(), name);
        }
    }

    // The words other tools have for the same step are taken for ours.
    #[test]
    fn a_step_is_read_in_the_words_of_the_tools_models_know() {
        for (theirs, ours) in [
            (
                json!({ "do": "left_click", "target": { "type": "ref", "ref": "ref_2" } }),
                json!({ "do": "left_click", "ref": "ref_2" }),
            ),
            (
                json!({ "do": "scroll", "target": { "type": "coordinate", "x": 3, "y": 4 },
                        "scroll_direction": "down", "scroll_amount": 5 }),
                json!({ "do": "scroll", "x": 3, "y": 4, "way": "down", "amount": 5 }),
            ),
            (
                json!({ "do": "left_click_drag", "from": { "x": 1, "y": 2 },
                        "target": { "x": 3, "y": 4 } }),
                json!({ "do": "left_click_drag", "x": 1, "y": 2, "to_x": 3, "to_y": 4 }),
            ),
            (
                json!({ "do": "key", "text": "ctrl+a" }),
                json!({ "do": "key", "keys": "ctrl+a" }),
            ),
            (
                json!({ "do": "hold_key", "text": "a", "duration": 2 }),
                json!({ "do": "hold_key", "keys": "a", "seconds": 2 }),
            ),
            (
                json!({ "do": "javascript_exec", "text": "1" }),
                json!({ "do": "javascript_exec", "code": "1" }),
            ),
            (
                json!({ "do": "switch_tab", "tab_id": "tab-2" }),
                json!({ "do": "switch_tab", "tab": "tab-2" }),
            ),
        ] {
            assert_eq!(read(&[theirs]).unwrap(), read(&[ours]).unwrap());
        }
        let typed =
            json!({ "do": "type", "element": "field \"Name\"", "text": "Ada", "enter": true });
        let Step::Type { at, enter, .. } = &read(&[typed]).unwrap()[0] else {
            panic!("it types")
        };
        assert!(at.is_some() && *enter);
    }

    // An answer in a server's place is for the addresses that hold what it names, in its order.
    #[test]
    fn an_answer_is_for_the_addresses_it_names() {
        let answer = |address: &str, method: Option<&str>| Answer {
            address: address.to_owned(),
            method: method.map(str::to_owned),
            ..Answer::default()
        };
        let asked = "http://localhost:3000/api/users/12?full=1";
        assert!(answer("/api/users", None).is_for("GET", asked));
        assert!(answer("/api/*/12", Some("get")).is_for("GET", asked));
        assert!(!answer("/12*/api", None).is_for("GET", asked));
        assert!(!answer("/api", Some("POST")).is_for("GET", asked));
    }

    // What a site may do something of is told from what only looks.
    #[test]
    fn going_and_reading_act_on_nothing() {
        let acts = |step: serde_json::Value| read(&[step]).unwrap()[0].acts();
        assert!(acts(json!({ "do": "left_click", "ref": "ref_1" })));
        assert!(acts(json!({ "do": "type", "text": "a" })));
        for step in [
            json!({ "do": "navigate", "url": "https://example.com" }),
            json!({ "do": "read_page" }),
            json!({ "do": "scroll", "way": "down" }),
            json!({ "do": "hover", "x": 1, "y": 1 }),
        ] {
            assert!(!acts(step));
        }
    }
}
