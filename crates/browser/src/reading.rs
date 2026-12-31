//! A page told in words: its things, each with a reference to act on it by, and what is looked
//! for among them.

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::seen::{Thing, cut};
use crate::step::Filter;

/// The longest name of a thing, or what a field holds, that is told whole. A text's own words
/// are told whole.
const LONGEST_NAME: usize = 200;

/// The longest address told whole.
const LONGEST_ADDRESS: usize = 120;

/// How deep among the things of a page a reading goes where nothing is said.
pub const DEPTH: u32 = 15;

/// What one reference is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referred {
    /// The page or frame of another process it is in, by its session.
    pub session: String,
    /// The frame it is in.
    pub frame: String,
    /// The browser's number for its element.
    pub element: i64,
    /// What it was, for saying what is gone: `button "Save"`.
    pub was: String,
}

/// The references given out for one tab. One thing keeps its own for as long as its page is
/// there, and none is ever given to another.
#[derive(Debug, Default)]
pub struct References {
    last: u32,
    given: HashMap<(String, i64), u32>,
    referred: HashMap<u32, Referred>,
}

impl References {
    /// `thing`'s, given now if it had none; none for what has no element to act on.
    pub fn of(&mut self, thing: &Thing) -> Option<String> {
        let at = (thing.session.clone(), thing.element?);
        let number = match self.given.get(&at) {
            Some(number) => *number,
            None => {
                self.last += 1;
                self.given.insert(at.clone(), self.last);
                self.last
            }
        };
        self.referred.insert(
            number,
            Referred {
                session: at.0,
                frame: thing.frame.clone(),
                element: at.1,
                was: called(thing),
            },
        );
        Some(format!("ref_{number}"))
    }

    /// What `reference` is of, if it was given and its page is there.
    #[must_use]
    pub fn referred(&self, reference: &str) -> Option<&Referred> {
        let number: u32 = reference
            .trim_start_matches('[')
            .trim_end_matches(']')
            .strip_prefix("ref_")?
            .parse()
            .ok()?;
        self.referred.get(&number)
    }

    /// Whether `reference` was ever given.
    #[must_use]
    pub fn was_given(&self, reference: &str) -> bool {
        reference
            .strip_prefix("ref_")
            .and_then(|number| number.parse::<u32>().ok())
            .is_some_and(|number| (1..=self.last).contains(&number))
    }

    /// Let go of those of `session`, whose page is gone; of all where none is named.
    pub fn forget(&mut self, session: Option<&str>) {
        let keeps = |of: &str| session.is_some_and(|session| session != of);
        self.given.retain(|(of, _), _| keeps(of));
        self.referred.retain(|_, referred| keeps(&referred.session));
    }
}

/// `thing` by what it is and is called.
fn called(thing: &Thing) -> String {
    if thing.name.is_empty() {
        thing.role.clone()
    } else {
        format!("{} {:?}", thing.role, cut(&thing.name, 60))
    }
}

/// What a reading gives of a page.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// How much of it.
    pub filter: Filter,
    /// How deep.
    pub depth: u32,
    /// The address of the page, which one of its own is told without.
    pub address: &'a str,
}

/// `things` told as `asked`, each on a line of its own, a thing in another set in from it.
/// Second, how many there are that were left out for being out of view.
pub fn told(things: &[Thing], asked: Asked<'_>, references: &mut References) -> (String, usize) {
    let mut telling = Telling {
        asked,
        references,
        out: String::new(),
        out_of_view: 0,
        too_deep: false,
    };
    for thing in things {
        telling.tell(thing, 0);
    }
    if telling.too_deep {
        telling
            .out
            .push_str("(there is more further in: read it by the `ref` it is in, or a `depth`)\n");
    }
    (telling.out, telling.out_of_view)
}

struct Telling<'a> {
    asked: Asked<'a>,
    references: &'a mut References,
    out: String,
    out_of_view: usize,
    too_deep: bool,
}

impl Telling<'_> {
    fn tell(&mut self, thing: &Thing, deep: u32) {
        if self.asked.filter != Filter::All && !thing.in_view() {
            self.out_of_view += usize::from(thing.role != "text");
            return;
        }
        let told = self.asked.filter != Filter::Interactive || thing.acts;
        if !told {
            for thing in &thing.inside {
                self.tell(thing, deep);
            }
            return;
        }
        if deep >= self.asked.depth {
            self.too_deep = true;
            return;
        }
        let line = line(thing, self.asked.address, self.references);
        for _ in 0..deep {
            self.out.push_str("  ");
        }
        self.out.push_str(&line);
        self.out.push('\n');
        for thing in &thing.inside {
            self.tell(thing, deep + 1);
        }
    }
}

/// One thing on one line.
fn line(thing: &Thing, page: &str, references: &mut References) -> String {
    let faint = thing.drawn.is_some_and(|drawn| drawn.same_colour);
    if thing.role == "text" {
        let faint = if faint {
            " (drawn in the colour behind it)"
        } else {
            ""
        };
        return format!("text {:?}{faint}", thing.name);
    }
    let mut line = thing.role.clone();
    if !thing.name.is_empty() {
        let _ = write!(line, " {:?}", cut(&thing.name, LONGEST_NAME));
        if thing.label {
            line.push_str(" (a name not shown)");
        }
    }
    if let Some(reference) = references.of(thing) {
        let _ = write!(line, " [{reference}]");
    }
    if let Some(value) = &thing.value {
        let _ = write!(line, " holds {:?}", cut(value, LONGEST_NAME));
    }
    for state in &thing.states {
        let _ = write!(line, ", {state}");
    }
    if let Some(address) = &thing.address {
        let _ = write!(line, " to {}", cut(&within(address, page), LONGEST_ADDRESS));
    }
    line
}

/// `address` as `page` would write it: without the site where that is its own.
fn within(address: &str, page: &str) -> String {
    let site = |address: &str| -> Option<usize> {
        let after = address.find("://")? + 3;
        Some(after + address[after..].find('/').unwrap_or(address.len() - after))
    };
    let address = crate::seen::tidy(address);
    match (site(&address), site(page)) {
        (Some(end), Some(own)) if address[..end] == page[..own] && end < address.len() => {
            address[end..].to_owned()
        }
        _ => address,
    }
}

/// The things that look most like `query`, best first, at most `most`, each with how well it
/// does of 1: what it is and is called, what it holds, and the words beside it.
#[must_use]
pub fn like<'a>(things: &'a [Thing], query: &str, most: usize) -> Vec<(f64, &'a Thing)> {
    let looked_for = Looked::for_(query);
    let mut found = Vec::new();
    for thing in things {
        look(thing, "", &looked_for, &mut found);
    }
    found.sort_by(|(a, one), (b, other)| {
        b.total_cmp(a)
            .then_with(|| other.in_view().cmp(&one.in_view()))
    });
    found.truncate(most);
    found
}

/// What tells how near things are to one another by what they mean.
pub trait Meaning: Send + Sync + std::fmt::Debug {
    /// How near each of `these` is to `query`, the nearest highest; none where it cannot be told.
    fn near(
        &self,
        query: String,
        these: Vec<String>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<f32>>> + Send>>;
}

/// The most things of a page asked about by what they mean. **Provisional**: a long page's.
const MOST_MEANT: usize = 400;

/// The things of a page that say something, each with what it is and says, for telling what they
/// mean: what can be acted on first, and no more than are asked about at once.
#[must_use]
pub fn meant(things: &[Thing]) -> Vec<(String, &Thing)> {
    fn each<'a>(thing: &'a Thing, within: &str, into: &mut Vec<(String, &'a Thing)>) {
        let mut inside = within;
        if thing.role != "text" && thing.element.is_some() && !thing.name.trim().is_empty() {
            let around = if within.is_empty() {
                String::new()
            } else {
                format!(", in {within}")
            };
            into.push((
                cut(&format!("{} {}{around}", thing.role, thing.name), 300),
                thing,
            ));
            inside = &thing.name;
        }
        for one in &thing.inside {
            each(one, inside, into);
        }
    }
    let mut all = Vec::new();
    for thing in things {
        each(thing, "", &mut all);
    }
    all.sort_by_key(|(_, thing)| !thing.acts);
    all.truncate(MOST_MEANT);
    all
}

struct Looked {
    words: Vec<String>,
    /// A role it names, which is then what is wanted.
    role: Option<&'static str>,
}

/// What a person calls a thing, and the roles that is.
const CALLED: [(&str, &[&str]); 16] = [
    ("button", &["button", "popupbutton"]),
    ("link", &["link"]),
    ("field", &["textbox", "searchbox", "combobox", "spinbutton"]),
    ("input", &["textbox", "searchbox", "combobox", "spinbutton"]),
    ("textbox", &["textbox", "searchbox"]),
    ("box", &["checkbox", "textbox", "searchbox"]),
    ("checkbox", &["checkbox", "switch"]),
    ("dropdown", &["combobox", "popupbutton", "listbox"]),
    ("menu", &["menu", "menuitem", "popupbutton", "combobox"]),
    ("tab", &["tab"]),
    ("image", &["image", "img"]),
    ("picture", &["image", "img"]),
    ("heading", &["heading"]),
    ("title", &["heading"]),
    ("table", &["table", "grid"]),
    ("dialog", &["dialog", "alertdialog"]),
];

fn words_of(text: &str) -> Vec<String> {
    text.split(|letter: char| !letter.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect()
}

impl Looked {
    fn for_(query: &str) -> Self {
        let mut words = words_of(query);
        let role = words
            .iter()
            .find_map(|word| CALLED.iter().find(|(called, _)| called == word))
            .map(|(called, _)| *called);
        // Words that say nothing of which one is meant.
        words.retain(|word| {
            Some(word.as_str()) != role
                && ![
                    "the", "a", "an", "to", "for", "of", "on", "in", "with", "that",
                ]
                .contains(&word.as_str())
        });
        Self { words, role }
    }

    /// How well a thing called `name`, a `role`, with `beside` around it, is what is looked
    /// for, of 1.
    fn how_well(&self, role: &str, name: &[String], beside: &[String]) -> f64 {
        let is_the_role = self.role.is_some_and(|called| {
            CALLED
                .iter()
                .find(|(of, _)| *of == called)
                .is_some_and(|(_, roles)| roles.contains(&role))
        });
        if self.words.is_empty() {
            return if is_the_role { 0.6 } else { 0.0 };
        }
        // A word counts whole where it is in its name, less where it begins or ends one that
        // is, and least where it is only near.
        let mut score = 0.0;
        for word in &self.words {
            score += if name.contains(word) {
                1.0
            } else if name.iter().any(|of| {
                word.len() > 2 && (of.starts_with(word.as_str()) || word.starts_with(of.as_str()))
            }) {
                0.7
            } else if beside.contains(word) {
                0.4
            } else {
                0.0
            };
        }
        #[allow(clippy::cast_precision_loss)]
        let matched = score / self.words.len() as f64;
        if matched == 0.0 {
            return 0.0;
        }
        // Of two that hold the words, the one that holds little else.
        #[allow(clippy::cast_precision_loss)]
        let spare = 1.0 / (1.0 + name.len().saturating_sub(self.words.len()) as f64);
        let role = match self.role {
            None => 0.5,
            Some(_) if is_the_role => 1.0,
            Some(_) => 0.0,
        };
        matched.mul_add(0.7, role * 0.2) + spare * 0.1
    }
}

fn look<'a>(
    thing: &'a Thing,
    before: &str,
    looked_for: &Looked,
    found: &mut Vec<(f64, &'a Thing)>,
) {
    if thing.role != "text" && thing.element.is_some() {
        let mut name = words_of(&thing.name);
        name.extend(thing.value.iter().flat_map(|value| words_of(value)));
        name.push(thing.role.clone());
        let mut inside = Vec::new();
        thing.words(&mut inside);
        let mut beside = words_of(&inside.join(" "));
        beside.truncate(60);
        beside.extend(words_of(before));
        let how_well = looked_for.how_well(&thing.role, &name, &beside);
        // One whose words are all in something smaller in it is that one's to be.
        if how_well >= 0.35 {
            found.push((how_well, thing));
        }
    }
    let mut before = String::new();
    for inner in &thing.inside {
        look(inner, &before, looked_for, found);
        let mut words = Vec::new();
        inner.words(&mut words);
        before = cut(&words.join(" "), 200);
    }
}

/// The words a person reads among `things`, a line for each thing that stands by itself.
#[must_use]
pub fn words(things: &[Thing]) -> String {
    // What a page is about, where it says which part that is.
    let mut mains = Vec::new();
    for thing in things {
        main_part(thing, &mut mains);
    }
    let mut out = String::new();
    if mains.is_empty() {
        for thing in things {
            lines(thing, &mut out);
        }
    } else {
        for thing in mains {
            lines(thing, &mut out);
        }
    }
    out.trim_end().to_owned()
}

fn main_part<'a>(thing: &'a Thing, into: &mut Vec<&'a Thing>) {
    if matches!(thing.role.as_str(), "main" | "article") {
        into.push(thing);
        return;
    }
    for thing in &thing.inside {
        main_part(thing, into);
    }
}

/// The roles whose words run on in the line they are in.
const IN_LINE: [&str; 13] = [
    "text",
    "link",
    "emphasis",
    "strong",
    "code",
    "mark",
    "subscript",
    "superscript",
    "time",
    "button",
    "insertion",
    "deletion",
    "abbr",
];

fn lines(thing: &Thing, out: &mut String) {
    let in_line = IN_LINE.contains(&thing.role.as_str());
    let words = |out: &mut String, words: &str| {
        if !(out.is_empty() || out.ends_with(['\n', ' '])) {
            out.push(' ');
        }
        out.push_str(words);
    };
    if !in_line && !(out.is_empty() || out.ends_with('\n')) {
        out.push('\n');
    }
    if thing.role == "text" || thing.is_said() {
        words(out, &thing.name);
    }
    for inner in &thing.inside {
        lines(inner, out);
    }
    if !in_line && !(out.is_empty() || out.ends_with('\n')) {
        out.push('\n');
    }
}
