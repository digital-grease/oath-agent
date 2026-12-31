//! What a page shows a person, made of what its browser says of it.
//!
//! Two of the browser's own accounts are put together: its accessibility tree, which says what
//! each thing on the page is and is called, as a screen reader is told, and its snapshot of the
//! layout, which says where each is drawn and how. What a person could not see is left out: a
//! page made to steer whoever reads it hides its words from people and not from programs, by a
//! place outside the page, a size of nothing, no opacity, or a parent that clips it away. Words
//! drawn in the colour behind them are kept, since a picture may be what is behind them, and are
//! said to be; and a name nobody sees, which screen readers alone are told, is marked as a label.
//!
//! Everything here is a pure function of the browser's answers.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

/// The styles a snapshot is asked for, in the order [`Layout`] reads them.
pub const STYLES: [&str; 9] = [
    "visibility",
    "opacity",
    "overflow-x",
    "overflow-y",
    "position",
    "transform",
    "color",
    "font-size",
    "clip-path",
];

/// The least opacity a person sees anything at. **Provisional**.
const LEAST_OPACITY: f64 = 0.05;

/// The smallest letters a person reads, in pixels. **Provisional**.
const LEAST_LETTERS: f64 = 3.0;

/// How near a text's colour may be to what is behind it, of 255 in each part, before it is said
/// to be drawn in it. **Provisional**.
const SAME_COLOUR: i32 = 12;

/// A rectangle: its left, top, right and bottom.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    /// Its left.
    pub left: f64,
    /// Its top.
    pub top: f64,
    /// Its right.
    pub right: f64,
    /// Its bottom.
    pub bottom: f64,
}

impl Rect {
    /// Everywhere.
    const ALL: Self = Self {
        left: f64::MIN,
        top: f64::MIN,
        right: f64::MAX,
        bottom: f64::MAX,
    };

    fn read(numbers: &Value) -> Option<Self> {
        let at = |i: usize| numbers.get(i).and_then(Value::as_f64);
        let (left, top) = (at(0)?, at(1)?);
        Some(Self {
            left,
            top,
            right: left + at(2)?,
            bottom: top + at(3)?,
        })
    }

    pub(crate) fn and(self, other: Self) -> Self {
        Self {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        }
    }

    fn or(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }

    fn moved(self, x: f64, y: f64) -> Self {
        Self {
            left: self.left + x,
            top: self.top + y,
            right: self.right + x,
            bottom: self.bottom + y,
        }
    }

    /// Whether there is anything of it.
    #[must_use]
    pub fn is_something(self) -> bool {
        self.right - self.left >= 1.0 && self.bottom - self.top >= 1.0
    }
}

/// How one thing on a page is drawn.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Drawn {
    /// Where, in the pixels of the view, cut to what of it a person can ever bring to be seen.
    pub at: Rect,
    /// Whether some of it is in view now.
    pub in_view: bool,
    /// Whether its words are drawn in the colour behind them.
    pub same_colour: bool,
}

/// Where everything of one session's documents is drawn, by the browser's number for it.
#[derive(Debug, Clone, Default)]
pub struct Layout {
    drawn: HashMap<i64, Drawn>,
    clickable: HashSet<i64>,
    /// What a field says while it is empty.
    prompts: HashMap<i64, String>,
    /// Where the inside of each frame's element is, by its number.
    insides: HashMap<i64, Rect>,
    /// Where its own top document scrolls to.
    scrolled: (f64, f64),
    /// Each text that is drawn, by its number, with what it says, in the page's own order.
    texts: Vec<(i64, String)>,
    /// What each thing of its documents is in, and where it comes among them all.
    placed: HashMap<i64, (Option<i64>, usize)>,
}

/// How the parents of a thing cut it.
#[derive(Debug, Clone, Copy)]
struct Cut {
    /// To what can ever be seen of it.
    ever: Rect,
    /// To what is seen of it now.
    now: Rect,
}

impl Cut {
    const NONE: Self = Self {
        ever: Rect::ALL,
        now: Rect::ALL,
    };

    fn and(self, rect: Rect, for_good: bool) -> Self {
        Self {
            ever: if for_good {
                self.ever.and(rect)
            } else {
                self.ever
            },
            now: self.now.and(rect),
        }
    }
}

/// What a thing passes on to those in it.
#[derive(Debug, Clone, Copy)]
struct Within {
    /// For what is laid out in its place.
    flow: Cut,
    /// For what is placed by the nearest positioned parent.
    placed: Cut,
    /// For what is placed by the window.
    fixed: Cut,
    opacity: f64,
}

impl Layout {
    /// Read `snapshot`, as `DOMSnapshot.captureSnapshot` answers for [`STYLES`], of documents
    /// whose top one is drawn in `window`, the rectangle of the view it has.
    #[must_use]
    pub fn read(snapshot: &Value, window: Rect) -> Self {
        let mut layout = Self::default();
        let strings = &snapshot["strings"];
        let documents = snapshot["documents"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        // A document in a frame comes after the one its frame is in, and is found by it.
        let mut windows: HashMap<usize, (Rect, f64)> = HashMap::from([(0, (window, 1.0))]);
        for (index, document) in documents.iter().enumerate() {
            let Some(&(window, opacity)) = windows.get(&index) else {
                continue;
            };
            if index == 0 {
                layout.scrolled = scrolled(document);
            }
            for (inner, at, opacity) in layout.take(document, strings, window, opacity) {
                windows.insert(inner, (at, opacity));
            }
        }
        layout
    }

    /// Take one document in, and say which others are in frames of its, and where.
    fn take(
        &mut self,
        document: &Value,
        strings: &Value,
        window: Rect,
        opacity: f64,
    ) -> Vec<(usize, Rect, f64)> {
        let nodes = &document["nodes"];
        let boxes = &document["layout"];
        let number = |list: &Value, i: usize| list.get(i).and_then(Value::as_i64);
        let string = |index: Option<i64>| {
            index
                .and_then(|index| usize::try_from(index).ok())
                .and_then(|index| strings.get(index))
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        // From the document's pixels to the view's.
        let (x, y) = scrolled(document);
        let (x, y) = (window.left - x, window.top - y);
        let size = |name: &str| document[name].as_f64().unwrap_or(f64::MAX);
        let page = Rect {
            left: 0.0,
            top: 0.0,
            right: size("contentWidth"),
            bottom: size("contentHeight"),
        }
        .moved(x, y);
        let top = Within {
            flow: Cut::NONE.and(page, true).and(window, false),
            placed: Cut::NONE.and(page, true).and(window, false),
            fixed: Cut::NONE.and(window, true),
            opacity,
        };
        let mut drawn_as: HashMap<usize, usize> = HashMap::new();
        let indexes = boxes["nodeIndex"].as_array().map_or(&[][..], Vec::as_slice);
        for (at, node) in indexes.iter().enumerate() {
            if let Some(node) = node.as_u64().and_then(|node| usize::try_from(node).ok()) {
                drawn_as.insert(node, at);
            }
        }
        let frames: HashMap<usize, usize> = rare(&nodes["contentDocumentIndex"]).collect();
        let clickable: HashSet<usize> = nodes["isClickable"]["index"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|index| usize::try_from(index.as_u64()?).ok())
            .collect();
        let count = nodes["nodeName"].as_array().map_or(0, Vec::len);
        let mut within: Vec<Within> = Vec::with_capacity(count);
        // What a page's own element, or its body where that says nothing, does with what is too
        // much for it is the window's to do, and cuts nothing by where they are.
        let mut the_windows = true;
        let mut inner = Vec::new();
        for node in 0..count {
            // A parent comes before those in it.
            let parent = number(&nodes["parentIndex"], node)
                .and_then(|parent| usize::try_from(parent).ok())
                .and_then(|parent| within.get(parent))
                .copied()
                .unwrap_or(top);
            let backend = number(&nodes["backendNodeId"], node).unwrap_or_default();
            let in_it = number(&nodes["parentIndex"], node)
                .and_then(|parent| usize::try_from(parent).ok())
                .and_then(|parent| number(&nodes["backendNodeId"], parent));
            let comes = self.placed.len();
            self.placed.insert(backend, (in_it, comes));
            if clickable.contains(&node) {
                self.clickable.insert(backend);
            }
            let attributes = nodes["attributes"][node].as_array();
            if let Some(prompt) = attributes.and_then(|attributes| {
                attributes
                    .chunks(2)
                    .find(|pair| string(pair[0].as_i64()) == "placeholder")
                    .and_then(|pair| pair.get(1))
                    .map(|prompt| string(prompt.as_i64()))
            }) {
                self.prompts.insert(backend, prompt.to_owned());
            }
            let Some(&at) = drawn_as.get(&node) else {
                within.push(parent);
                continue;
            };
            let style = |which: usize| string(number(&boxes["styles"][at], which));
            let own = Rect::read(&boxes["bounds"][at]).map(|own| own.moved(x, y));
            let is_text = number(&nodes["nodeType"], node) == Some(3);
            // A text's box has no style of its own but its parent's.
            let position = if is_text { "static" } else { style(4) };
            let opacity = if is_text {
                parent.opacity
            } else {
                parent.opacity * style(1).parse().unwrap_or(1.0)
            };
            let cut = match position {
                "fixed" => parent.fixed,
                "absolute" => parent.placed,
                _ => parent.flow,
            };
            if let Some(own) = own {
                let ever = own.and(cut.ever);
                let letters: f64 = style(7)
                    .strip_suffix("px")
                    .and_then(|size| size.parse().ok())
                    .unwrap_or(f64::MAX);
                let seen = style(0) != "hidden"
                    && style(0) != "collapse"
                    && opacity >= LEAST_OPACITY
                    && (!is_text || letters >= LEAST_LETTERS)
                    && clips_nothing_away(style(8));
                if seen && ever.is_something() {
                    // With nothing drawn behind it, a page is white.
                    let behind = colour(string(number(&boxes["blendedBackgroundColors"], at)))
                        .filter(|(_, much)| *much > 0.0)
                        .unwrap_or(([255; 3], 1.0));
                    let same_colour =
                        is_text && colour(style(6)).is_some_and(|letters| near(behind, letters));
                    if is_text {
                        let says = tidy(string(number(&nodes["nodeValue"], node)));
                        if !says.is_empty() {
                            self.texts.push((backend, says));
                        }
                    }
                    self.drawn.insert(
                        backend,
                        Drawn {
                            at: ever,
                            in_view: own.and(cut.now).is_something(),
                            same_colour,
                        },
                    );
                }
                let cuts = |overflow: &str| match overflow {
                    "hidden" | "clip" => Some(true),
                    "auto" | "scroll" => Some(false),
                    _ => None,
                };
                let mut flow = cut;
                let named = string(number(&nodes["nodeName"], node));
                let is_the_windows = match named {
                    "HTML" => true,
                    "BODY" => the_windows,
                    _ => false,
                };
                if named == "HTML" {
                    the_windows = style(2) == "visible" && style(3) == "visible";
                }
                if !(is_text || is_the_windows) {
                    // Each way is cut by itself.
                    for (overflow, rect) in [
                        (
                            style(2),
                            Rect {
                                left: own.left,
                                right: own.right,
                                ..Rect::ALL
                            },
                        ),
                        (
                            style(3),
                            Rect {
                                top: own.top,
                                bottom: own.bottom,
                                ..Rect::ALL
                            },
                        ),
                    ] {
                        if let Some(for_good) = cuts(overflow) {
                            flow = flow.and(rect, for_good);
                        }
                    }
                }
                let moved = !matches!(style(5), "none" | "");
                if let Some(&document) = frames.get(&node) {
                    let inside = inside(own, &boxes["clientRects"][at]);
                    self.insides.insert(backend, inside);
                    let inside = inside.and(cut.ever);
                    if inside.is_something() && opacity >= LEAST_OPACITY {
                        inner.push((document, inside, opacity));
                    }
                } else if matches!(
                    string(number(&nodes["nodeName"], node)),
                    "IFRAME" | "FRAME" | "OBJECT" | "EMBED"
                ) {
                    // Another process's: only where it is can be said here.
                    self.insides
                        .insert(backend, inside(own, &boxes["clientRects"][at]));
                }
                within.push(Within {
                    flow,
                    placed: if position == "static" && !moved {
                        parent.placed
                    } else {
                        flow
                    },
                    fixed: if moved { flow } else { parent.fixed },
                    opacity,
                });
            } else {
                within.push(parent);
            }
        }
        inner
    }

    /// How what the browser numbers `backend` is drawn; none where a person sees nothing of it.
    #[must_use]
    pub fn of(&self, backend: i64) -> Option<Drawn> {
        self.drawn.get(&backend).copied()
    }

    /// Where the page inside the frame's element `backend` is drawn.
    #[must_use]
    pub fn inside(&self, backend: i64) -> Option<Rect> {
        self.insides.get(&backend).copied()
    }

    /// What `backend` is in.
    fn within(&self, backend: i64) -> Option<i64> {
        self.placed.get(&backend)?.0
    }

    /// Where `backend` comes among all there is.
    fn comes(&self, backend: i64) -> usize {
        self.placed
            .get(&backend)
            .map_or(usize::MAX, |(_, comes)| *comes)
    }

    /// Whether `name` is what the empty field `backend` says to whoever sees it.
    #[must_use]
    pub fn prompts(&self, backend: i64, name: &str) -> bool {
        self.prompts
            .get(&backend)
            .is_some_and(|prompt| squeezed(prompt) == squeezed(name))
    }

    /// How far its top document is scrolled.
    #[must_use]
    pub const fn scrolled(&self) -> (f64, f64) {
        self.scrolled
    }
}

/// Whether a password, or a payment card's number, is filled in anywhere in `snapshot`, as
/// `DOMSnapshot.captureSnapshot` answers.
#[must_use]
pub fn is_guarded(snapshot: &Value) -> bool {
    let strings = &snapshot["strings"];
    let word = |at: &Value| {
        at.as_u64()
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| strings.get(at))
            .and_then(Value::as_str)
            .unwrap_or_default()
    };
    let documents = snapshot["documents"].as_array();
    documents.into_iter().flatten().any(|document| {
        let nodes = &document["nodes"];
        let filled = &nodes["inputValue"];
        let filled = (filled["index"].as_array().into_iter().flatten())
            .zip(filled["value"].as_array().into_iter().flatten());
        filled
            .filter(|(_, says)| !word(says).is_empty())
            .any(|(node, _)| {
                let node = node.as_u64().and_then(|node| usize::try_from(node).ok());
                let attributes = node.and_then(|node| nodes["attributes"][node].as_array());
                attributes
                    .into_iter()
                    .flat_map(|all| all.chunks(2))
                    .any(|pair| {
                        let says = pair
                            .get(1)
                            .map_or("", |says| word(says))
                            .to_ascii_lowercase();
                        match word(&pair[0]) {
                            "type" => says == "password",
                            "autocomplete" => ["cc-number", "cc-csc", "cc-exp", "password"]
                                .iter()
                                .any(|kind| says.contains(kind)),
                            _ => false,
                        }
                    })
            })
    })
}

fn scrolled(document: &Value) -> (f64, f64) {
    let by = |name: &str| document[name].as_f64().unwrap_or(0.0);
    (by("scrollOffsetX"), by("scrollOffsetY"))
}

/// A frame's element, less its border.
fn inside(own: Rect, client: &Value) -> Rect {
    match Rect::read(client) {
        Some(client) if client.is_something() => client.moved(own.left, own.top),
        _ => own,
    }
}

/// The nodes a list that names few of them names, each with its number.
fn rare(list: &Value) -> impl Iterator<Item = (usize, usize)> {
    let of = |name: &str| list[name].as_array().map_or(&[][..], Vec::as_slice);
    of("index").iter().zip(of("value")).filter_map(|(a, b)| {
        Some((
            usize::try_from(a.as_u64()?).ok()?,
            usize::try_from(b.as_u64()?).ok()?,
        ))
    })
}

/// Whether a `clip-path` leaves something: the ways to hide an element by one leave a shape of
/// no size.
fn clips_nothing_away(path: &str) -> bool {
    !(path.starts_with("inset(50%")
        || path.starts_with("inset(100%")
        || path.starts_with("circle(0")
        || path.starts_with("polygon(0px 0px, 0px 0px"))
}

/// A colour as styles compute it, `rgb(1, 2, 3)` or `rgba(1, 2, 3, 0.5)`, or `#rrggbb` and
/// `#rrggbbaa` as a snapshot blends one: its three parts and how much of it there is.
fn colour(written: &str) -> Option<([i32; 3], f64)> {
    if let Some(hex) = written.strip_prefix('#') {
        let part = |at: usize| i32::from_str_radix(hex.get(at..at + 2)?, 16).ok();
        let alpha = part(6).map_or(1.0, |alpha| f64::from(alpha) / 255.0);
        return Some(([part(0)?, part(2)?, part(4)?], alpha));
    }
    let parts: Vec<f64> = written
        .strip_prefix("rgba(")
        .or_else(|| written.strip_prefix("rgb("))?
        .trim_end_matches(')')
        .split(',')
        .filter_map(|part| part.trim().parse().ok())
        .collect();
    let [red, green, blue, rest @ ..] = parts.as_slice() else {
        return None;
    };
    #[allow(clippy::cast_possible_truncation)]
    let whole = |part: &f64| part.round() as i32;
    Some((
        [whole(red), whole(green), whole(blue)],
        rest.first().copied().unwrap_or(1.0),
    ))
}

fn near((behind, _): ([i32; 3], f64), (letters, alpha): ([i32; 3], f64)) -> bool {
    let difference = behind
        .iter()
        .zip(letters)
        .map(|(a, b)| (a - b).abs())
        .max()
        .unwrap_or_default();
    f64::from(difference) * alpha < f64::from(SAME_COLOUR)
}

/// One thing on a page, as a person is told of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Thing {
    /// The page or frame of another process it is in, by its session.
    pub session: String,
    /// The frame it is in.
    pub frame: String,
    /// The browser's number for its element; none for what has none.
    pub element: Option<i64>,
    /// What it is: `button`, `heading`, `text`.
    pub role: String,
    /// What it is called, or for a text what it says.
    pub name: String,
    /// Whether its name is one screen readers are told and nobody sees.
    pub label: bool,
    /// Whether its name is said in place of the words in it, being the same.
    pub(crate) said: bool,
    /// The texts its name is said in place of, by their numbers.
    pub(crate) says: Vec<i64>,
    /// Whether what it is in is called by its words, and so has said them.
    pub(crate) repeated: bool,
    /// What it holds, for a field.
    pub value: Option<String>,
    /// How it stands: `disabled`, `checked`, `level 2`.
    pub states: Vec<String>,
    /// Where it leads.
    pub address: Option<String>,
    /// How it is drawn; none for one with something in it that is.
    pub drawn: Option<Drawn>,
    /// Whether it is there to be acted on.
    pub acts: bool,
    /// What is in it.
    pub inside: Vec<Self>,
}

impl Thing {
    /// What it says itself, that nothing it is in has said.
    #[must_use]
    pub fn says_itself(&self) -> Option<&str> {
        ((self.role == "text" || self.said) && !self.repeated).then_some(self.name.as_str())
    }

    fn was_said_above(&mut self) {
        self.repeated = true;
        self.inside.iter_mut().for_each(Self::was_said_above);
    }

    /// Whether anything of it is in view.
    #[must_use]
    pub fn in_view(&self) -> bool {
        self.drawn.is_some_and(|drawn| drawn.in_view) || self.inside.iter().any(Self::in_view)
    }

    /// Where it is, with all that is in it.
    #[must_use]
    pub fn at(&self) -> Option<Rect> {
        self.inside
            .iter()
            .filter_map(Self::at)
            .chain(self.drawn.map(|drawn| drawn.at))
            .reduce(Rect::or)
    }

    /// The words a person reads in it, in their order.
    pub fn words(&self, into: &mut Vec<String>) {
        into.extend(self.says_itself().map(str::to_owned));
        for thing in &self.inside {
            thing.words(into);
        }
    }
}

/// The roles there to be acted on.
const ACTED_ON: [&str; 22] = [
    "button",
    "checkbox",
    "combobox",
    "disclosuretriangle",
    "link",
    "listbox",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "option",
    "popupbutton",
    "radio",
    "scrollbar",
    "searchbox",
    "slider",
    "spinbutton",
    "switch",
    "tab",
    "textbox",
    "treeitem",
    "colorwell",
    "date",
];

/// The roles that say nothing of themselves: what is in one is told in its place.
const PASSED_OVER: [&str; 12] = [
    "generic",
    "none",
    "presentation",
    "rootwebarea",
    "inlinetextbox",
    "legend",
    "labeltext",
    "ignored",
    "linebreak",
    "layouttable",
    "layouttablerow",
    "layouttablecell",
];

/// What `tree` says is on a page of `session`, in its `frame`, as `Accessibility.getFullAXTree` answers for one
/// frame, drawn as `layout` says, with what a person sees nothing of left out.
#[must_use]
pub fn things(session: &str, frame: &str, tree: &Value, layout: &Layout) -> Vec<Thing> {
    let nodes = tree["nodes"].as_array().map_or(&[][..], Vec::as_slice);
    let by_id: HashMap<&str, &Value> = nodes
        .iter()
        .filter_map(|node| Some((node["nodeId"].as_str()?, node)))
        .collect();
    let Some(root) = nodes.iter().find(|node| node["parentId"].is_null()) else {
        return Vec::new();
    };
    let reading = Reading {
        session,
        frame,
        by_id,
        layout,
    };
    let mut out = Vec::new();
    reading.take(root, 0, &mut out);
    out
}

/// Put among `things`, all there is of one session's documents, each text that is drawn there
/// and that a screen reader is not told of: a person reads it all the same.
pub fn put_in_the_untold(things: &mut Vec<Thing>, session: &str, frame: &str, layout: &Layout) {
    let mut told = HashSet::new();
    let mut elements = HashSet::new();
    for thing in &*things {
        numbers(thing, &mut told, &mut elements);
    }
    // By the nearest thing each is in that is told of.
    let mut untold: HashMap<Option<i64>, Vec<Thing>> = HashMap::new();
    for (element, says) in &layout.texts {
        if told.contains(element) {
            continue;
        }
        let Some(drawn) = layout.of(*element) else {
            continue;
        };
        let mut within = layout.within(*element);
        while let Some(parent) = within
            && !elements.contains(&parent)
        {
            within = layout.within(parent);
        }
        untold.entry(within).or_default().push(Thing {
            session: session.to_owned(),
            frame: frame.to_owned(),
            element: Some(*element),
            role: "text".to_owned(),
            name: says.clone(),
            label: false,
            said: false,
            says: Vec::new(),
            repeated: false,
            value: None,
            states: Vec::new(),
            address: None,
            drawn: Some(drawn),
            acts: false,
            inside: Vec::new(),
        });
    }
    let of_none = untold.remove(&None);
    if !untold.is_empty() {
        for thing in &mut *things {
            put_in_each(thing, &mut untold, layout);
        }
    }
    if let Some(of_none) = of_none {
        in_their_places(things, of_none, layout);
    }
}

fn put_in_each(thing: &mut Thing, untold: &mut HashMap<Option<i64>, Vec<Thing>>, layout: &Layout) {
    for inner in &mut thing.inside {
        put_in_each(inner, untold, layout);
    }
    if thing.role == "text" || thing.element.is_none() {
        return;
    }
    let Some(mut texts) = untold.remove(&thing.element) else {
        return;
    };
    // A thing called by one already says it.
    texts.retain(|text| {
        let is_its_name = !thing.name.is_empty() && squeezed(&thing.name) == squeezed(&text.name);
        thing.said |= is_its_name;
        !is_its_name
    });
    in_their_places(&mut thing.inside, texts, layout);
}

/// Put `texts` among `things`, each where it comes on the page.
fn in_their_places(things: &mut Vec<Thing>, texts: Vec<Thing>, layout: &Layout) {
    if texts.is_empty() {
        return;
    }
    let mut last = 0;
    let mut keyed: Vec<(usize, Thing)> = std::mem::take(things)
        .into_iter()
        .map(|thing| {
            // One whose place nobody knows stays after the one before it.
            last = (thing.element.map(|element| layout.comes(element)))
                .filter(|comes| *comes != usize::MAX)
                .unwrap_or(last);
            (last, thing)
        })
        .collect();
    keyed.extend(texts.into_iter().map(|text| {
        let comes = text.element.map_or(usize::MAX, |at| layout.comes(at));
        (comes, text)
    }));
    keyed.sort_by_key(|(comes, _)| *comes);
    things.extend(keyed.into_iter().map(|(_, thing)| thing));
}

fn numbers(thing: &Thing, texts: &mut HashSet<i64>, elements: &mut HashSet<i64>) {
    if let Some(element) = thing.element {
        if thing.role == "text" {
            texts.insert(element);
        } else {
            elements.insert(element);
        }
    }
    texts.extend(&thing.says);
    for thing in &thing.inside {
        numbers(thing, texts, elements);
    }
}

/// Put `inside` in the thing among `things` whose element in `session` is the frame `owner`;
/// what of it could not be put anywhere is given back.
pub fn put_in(
    things: &mut [Thing],
    session: &str,
    owner: i64,
    mut inside: Vec<Thing>,
) -> Vec<Thing> {
    for thing in things {
        if inside.is_empty() {
            break;
        }
        if thing.element == Some(owner) && thing.session == session {
            thing.inside.append(&mut inside);
        } else {
            inside = put_in(&mut thing.inside, session, owner, inside);
        }
    }
    inside
}

/// Mark each name among `things`, all there is on a page, that is one screen readers alone are
/// told: it is not among the words a person reads there. `prompted` says whether an empty
/// field says it itself.
pub fn mark_labels(things: &mut [Thing], prompted: &impl Fn(&str, i64, &str) -> bool) {
    let mut words = Vec::new();
    for thing in &*things {
        thing.words(&mut words);
    }
    let words = squeezed(&words.join(" "));
    mark(things, &words, &mut HashMap::new(), prompted);
}

fn mark(
    things: &mut [Thing],
    words: &str,
    known: &mut HashMap<String, bool>,
    prompted: &impl Fn(&str, i64, &str) -> bool,
) {
    for thing in things {
        if thing.role != "text" && !thing.name.is_empty() {
            let prompted = thing
                .element
                .is_some_and(|element| prompted(&thing.session, element, &thing.name));
            // One called by the first of its own words is called by what is seen.
            let name = squeezed(thing.name.trim_end_matches('…'));
            // One that is said in place of its own words is among them.
            let is_there = thing.said
                || thing.repeated
                || *known
                    .entry(name)
                    .or_insert_with_key(|name| words.contains(name.as_str()));
            thing.label = !prompted && !is_there;
        }
        mark(&mut thing.inside, words, known, prompted);
    }
}

struct Reading<'a> {
    session: &'a str,
    frame: &'a str,
    by_id: HashMap<&'a str, &'a Value>,
    layout: &'a Layout,
}

/// The deepest a page's things are followed. A page may nest them without end.
const DEEPEST: usize = 256;

impl Reading<'_> {
    fn take(&self, node: &Value, depth: usize, out: &mut Vec<Thing>) {
        let word = |of: &Value| {
            of["value"]
                .as_str()
                .map(tidy)
                .filter(|word| !word.is_empty())
        };
        let mut inside = Vec::new();
        if depth < DEEPEST {
            for child in node["childIds"].as_array().into_iter().flatten() {
                if let Some(child) = child.as_str().and_then(|child| self.by_id.get(child)) {
                    self.take(child, depth + 1, &mut inside);
                }
            }
        }
        let role = word(&node["role"]).unwrap_or_default().to_ascii_lowercase();
        let element = node["backendDOMNodeId"].as_i64();
        let drawn = element.and_then(|element| self.layout.of(element));
        let ignored = node["ignored"].as_bool().unwrap_or(false);
        if role == "statictext" && !ignored {
            let (Some(name), Some(drawn)) = (word(&node["name"]), drawn) else {
                return;
            };
            out.push(Thing {
                session: self.session.to_owned(),
                frame: self.frame.to_owned(),
                element,
                role: "text".to_owned(),
                name,
                label: false,
                said: false,
                says: Vec::new(),
                repeated: false,
                value: None,
                states: Vec::new(),
                address: None,
                drawn: Some(drawn),
                acts: false,
                inside: Vec::new(),
            });
            return;
        }
        let property = |name: &str| {
            node["properties"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|property| property["name"] == name)
                .map(|property| &property["value"]["value"])
        };
        let is = |name: &str| property(name).and_then(Value::as_bool) == Some(true);
        let clicked = element.is_some_and(|element| self.layout.clickable.contains(&element));
        let passed = ignored || PASSED_OVER.contains(&role.as_str());
        // A thing nobody sees with nothing in it that anybody does is not there.
        if drawn.is_none() && inside.is_empty() {
            return;
        }
        // A label is pressed for what it is of, which is told by itself.
        let its_own = !ignored && !matches!(role.as_str(), "rootwebarea" | "labeltext");
        if passed && !((clicked || is("focusable")) && its_own) {
            out.append(&mut inside);
            return;
        }
        let acts = ACTED_ON.contains(&role.as_str())
            || (role != "rootwebarea" && (is("focusable") || clicked));
        let mut words = Vec::new();
        for thing in &inside {
            thing.words(&mut words);
        }
        let words = words.join(" ");
        let name = word(&node["name"]).unwrap_or_else(|| {
            // One that is clicked and has no name is called what it says.
            if passed {
                cut(&words, 120)
            } else {
                String::new()
            }
        });
        // What it is called and nothing more is said once.
        let said = !name.is_empty() && squeezed(&name) == squeezed(&words);
        let mut says = Vec::new();
        if said {
            inside.retain(|thing| {
                let is_text = thing.role == "text";
                says.extend(thing.element.filter(|_| is_text));
                !is_text
            });
            inside.iter_mut().for_each(Thing::was_said_above);
        }
        let states = states(&property);
        let value = word(&node["value"]).filter(|value| *value != name);
        out.push(Thing {
            session: self.session.to_owned(),
            frame: self.frame.to_owned(),
            element,
            role: if passed { "clickable".to_owned() } else { role },
            label: false,
            said,
            says,
            repeated: false,
            name,
            value,
            states,
            address: property("url").and_then(Value::as_str).map(str::to_owned),
            drawn,
            acts,
            inside,
        });
    }
}

fn states<'a>(property: &impl Fn(&str) -> Option<&'a Value>) -> Vec<String> {
    let mut states = Vec::new();
    for name in ["disabled", "required", "readonly", "focused", "modal"] {
        if property(name).and_then(Value::as_bool) == Some(true) {
            states.push(name.to_owned());
        }
    }
    for name in ["checked", "pressed"] {
        match property(name).and_then(Value::as_str) {
            Some("true") => states.push(name.to_owned()),
            Some("false") => states.push(format!("not {name}")),
            Some("mixed") => states.push(format!("partly {name}")),
            _ => {}
        }
    }
    for (name, yes, no) in [
        ("selected", "selected", ""),
        ("expanded", "expanded", "collapsed"),
    ] {
        match property(name).and_then(Value::as_bool) {
            Some(true) => states.push(yes.to_owned()),
            Some(false) if !no.is_empty() => states.push(no.to_owned()),
            _ => {}
        }
    }
    if property("invalid")
        .and_then(Value::as_str)
        .is_some_and(|invalid| invalid != "false")
    {
        states.push("invalid".to_owned());
    }
    if let Some(level) = property("level").and_then(Value::as_i64) {
        states.push(format!("level {level}"));
    }
    states
}

/// What a page is full of that nobody sees and that says nothing: where a line may break, which way
/// it reads, whether a sign is drawn in colour, and the pictures of a font of icons.
const fn says_nothing(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD | 0x180E | 0x200B | 0x200E | 0x200F | 0x2060 | 0xFEFF
            | 0xFE00..=0xFE0F
            | 0xE000..=0xF8FF
            | 0xF_0000..=0x10_FFFF
    )
}

/// `address` as a person's browser shows it: the letters of other scripts, and not the numbers
/// they are sent as. What nobody would see is left a number, and so is what is no letter of any.
#[must_use]
pub fn readable(address: &str) -> String {
    let sent_as = |at: usize| {
        let digits = address.get(at..at + 3)?.strip_prefix('%')?;
        u8::from_str_radix(digits, 16)
            .ok()
            .filter(|byte| !byte.is_ascii())
    };
    let shown = |c: char| {
        !(oath_core::text::is_revealed(c)
            || says_nothing(c)
            || c.is_whitespace()
            || matches!(c, '\u{200C}' | '\u{200D}'))
    };
    let mut out = String::with_capacity(address.len());
    let mut at = 0;
    while let Some(next) = address[at..].chars().next() {
        let mut bytes = Vec::new();
        while let Some(byte) = sent_as(at + bytes.len() * 3) {
            bytes.push(byte);
        }
        if bytes.is_empty() {
            out.push(next);
            at += next.len_utf8();
            continue;
        }
        let end = at + bytes.len() * 3;
        match std::str::from_utf8(&bytes) {
            Ok(text) => {
                for c in text.chars() {
                    if shown(c) {
                        out.push(c);
                    } else {
                        for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                            out.push_str(&format!("%{byte:02X}"));
                        }
                    }
                }
            }
            Err(_) => out.push_str(&address[at..end]),
        }
        at = end;
    }
    out
}

/// `text` on one line, each run of spaces one, and nothing in it that a person could not see or
/// that would reorder what they do.
#[must_use]
pub fn tidy(text: &str) -> String {
    let text: String = text.chars().filter(|&c| !says_nothing(c)).collect();
    let words: Vec<&str> = text.split_whitespace().collect();
    oath_core::text::reveal(&words.join(" ")).to_string()
}

/// `text` with no white space and in small letters, for comparing.
pub(crate) fn squeezed(text: &str) -> String {
    text.split_whitespace().collect::<String>().to_lowercase()
}

/// `text`, at most `most` letters of it.
#[must_use]
pub fn cut(text: &str, most: usize) -> String {
    match text.char_indices().nth(most) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // An address is read in its own letters, and what a person could not see or could take for
    // something else in one stays the number it is sent as.
    #[test]
    fn an_address_reads_in_its_own_letters_and_hides_nothing() {
        let sent = "https://hi.example/wiki/%E0%A4%96%E0%A5%8B%E0%A4%9C?q=a%20b%2Fc&n=1%";
        assert_eq!(
            readable(sent),
            "https://hi.example/wiki/खोज?q=a%20b%2Fc&n=1%"
        );
        for kept in [
            "https://a.example/%E2%80%AEgpj.exe",
            "https://a.example/%E2%80%8B",
            "https://a.example/%C2%A0x",
            "https://a.example/%93%FA%96%7B",
            "https://a.example/%C3",
            "https://a.example/é%C",
        ] {
            assert_eq!(readable(kept), kept);
        }
        assert_eq!(readable("/%E0%A4%95%E2%80%AE%E0%A4%96"), "/क%E2%80%AEख");
    }

    // What nobody sees and says nothing goes; what would reorder or hide is shown for what it is.
    #[test]
    fn a_line_of_a_page_keeps_its_letters_and_shows_what_would_mislead() {
        assert_eq!(
            tidy(" Donau\u{AD}stadt \n ♥\u{FE0F} \u{F658} "),
            "Donaustadt ♥"
        );
        assert_eq!(tidy("\u{F658}"), "");
        assert_eq!(tidy("a\u{202E}b"), "a\\u{202E}b");
        assert_eq!(tidy("می\u{200C}خواهم"), "می\u{200C}خواهم");
    }
}
