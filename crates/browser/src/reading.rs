//! A page told in words: its things, each with a reference to act on it by, and what is looked
//! for among them.

use std::collections::HashMap;
use std::fmt::Write as _;

use oath_core::text::quoted;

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

/// The most things told of at once that are named to code too, beside the words. **Provisional**.
const MOST_NAMED: usize = 1_000;

/// One thing a reading told of, as code has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// What it is acted on by.
    pub reference: String,
    /// What it is.
    pub role: String,
    /// What it is called.
    pub name: String,
    /// What it holds.
    pub value: Option<String>,
    /// How it stands.
    pub states: Vec<String>,
    /// Where it leads, whole.
    pub address: Option<String>,
}

/// The references given out for one tab. One thing keeps its own for as long as its page is
/// there, and none is ever given to another.
#[derive(Debug, Default)]
pub struct References {
    last: u32,
    given: HashMap<(String, i64), u32>,
    referred: HashMap<u32, Referred>,
    /// Those told of since this was last asked, in the order they were.
    named: Vec<Named>,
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

    /// What was told of since this was last asked.
    pub fn named(&mut self) -> Vec<Named> {
        std::mem::take(&mut self.named)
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
        if session.is_none() {
            self.named.clear();
        }
    }
}

/// `thing` by what it is and is called.
fn called(thing: &Thing) -> String {
    if thing.name.is_empty() {
        thing.role.clone()
    } else {
        format!("{} {}", thing.role, quoted(&cut(&thing.name, 60)))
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
    /// Whether an address is told to its last letter, however long.
    pub whole: bool,
    /// Whether its person is signed in there, and nothing of that is told.
    pub signed_in: bool,
}

/// Whether `which` is a reference, as `ref_12`, and not what a thing is called.
#[must_use]
pub fn is_a_reference(which: &str) -> bool {
    let which = which.trim_start_matches('[').trim_end_matches(']');
    which
        .strip_prefix("ref_")
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// The things of a page that say something and are in view, each with a mark of what it is and
/// says, by which it is known again.
#[must_use]
pub fn in_view(things: &[Thing]) -> Vec<(u64, &Thing)> {
    use std::hash::{Hash as _, Hasher as _};
    fn each<'a>(thing: &'a Thing, into: &mut Vec<(u64, &'a Thing)>) {
        let says = thing.role == "text" || thing.acts || thing.role == "heading";
        let seen = thing.drawn.is_some_and(|drawn| drawn.in_view);
        if says && seen && !(thing.name.is_empty() && thing.value.is_none()) {
            let mut mark = std::collections::hash_map::DefaultHasher::new();
            (&thing.role, &thing.name).hash(&mut mark);
            // What an element is called may be another's too; which it is tells them apart, and a
            // text is the same wherever it is drawn anew.
            if thing.acts {
                thing.element.hash(&mut mark);
            }
            into.push((mark.finish(), thing));
        }
        for one in &thing.inside {
            each(one, into);
        }
    }
    let mut all = Vec::new();
    for thing in things {
        each(thing, &mut all);
    }
    all
}

/// How a thing stands, as a reading tells of one.
const STANDS: [&str; 19] = [
    "disabled",
    "required",
    "readonly",
    "focused",
    "modal",
    "checked",
    "not checked",
    "partly checked",
    "pressed",
    "not pressed",
    "partly pressed",
    "selected",
    "expanded",
    "collapsed",
    "invalid",
    "level 1",
    "level 2",
    "level 3",
    "level 4",
];

/// A thing as somebody describes it, `checkbox "Agree", not checked` or `field "Name" holds "Ada"`:
/// as a line of a reading does, or in words of their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Described {
    /// By its role and what it is called.
    Named {
        /// Its role; any where it is empty.
        role: String,
        /// What it is called.
        name: String,
        /// How it stands.
        stands: Vec<String>,
        /// What it holds.
        holds: Option<String>,
    },
    /// In words that are like it.
    Like(String),
}

impl Described {
    /// Read `written`.
    ///
    /// # Errors
    ///
    /// What of it says nothing that can be told of a thing.
    pub fn read(written: &str) -> Result<Self, String> {
        let Some((role, rest)) = written.split_once('"') else {
            return Ok(Self::Like(written.to_owned()));
        };
        let quoted = |text: &str| -> Option<(String, String)> {
            let mut name = String::new();
            let mut letters = text.char_indices();
            while let Some((at, letter)) = letters.next() {
                match letter {
                    '\\' if text[at + 1..].starts_with('"') => {
                        name.push('"');
                        letters.next();
                    }
                    '"' => return Some((name, text[at + 1..].to_owned())),
                    other => name.push(other),
                }
            }
            None
        };
        let unread = |what: &str| {
            format!(
                "{what:?} in {written:?} is nothing a thing is known by: after its name comes how \
                 it stands, as read_page tells them, `checkbox \"Agree\", not checked`, or \
                 `holds \"words\"`"
            )
        };
        let (name, mut rest) = quoted(rest).ok_or_else(|| unread(rest))?;
        let mut stands = Vec::new();
        let mut holds = None;
        // Its reference, and where a link leads, are said there too and are looked for by nobody.
        rest = rest.trim().to_owned();
        if let Some(after) = rest.strip_prefix("[ref_") {
            rest = after
                .split_once(']')
                .map_or_else(String::new, |(_, after)| after.trim().to_owned());
        }
        if let Some((before, held)) = rest.split_once("holds \"") {
            let (held, after) = quoted(held).ok_or_else(|| unread(held))?;
            holds = Some(held);
            rest = format!("{before} {after}");
        }
        if let Some((before, _)) = rest.split_once(" to ") {
            rest = before.to_owned();
        }
        for word in rest
            .split(',')
            .map(str::trim)
            .filter(|word| !word.is_empty())
        {
            let word = word.to_lowercase();
            let word = match word.as_str() {
                "unchecked" => "not checked",
                "enabled" => "not disabled",
                other => other,
            };
            if !(STANDS.contains(&word) || word == "not disabled") {
                return Err(unread(word));
            }
            stands.push(word.to_owned());
        }
        Ok(Self::Named {
            role: role.trim().to_lowercase(),
            name,
            stands,
            holds,
        })
    }
}

/// The things of a page that are called `which`: by its role and its words between quotes where
/// it is written so, `button "Save"`, and by a good likeness where it is not. One that is called
/// just that is meant before one whose name only holds it, and what can be worked before what only
/// has it inside.
#[must_use]
pub fn called_so<'a>(things: &'a [Thing], which: &str) -> Vec<&'a Thing> {
    fn every<'a>(things: &'a [Thing], into: &mut Vec<&'a Thing>) {
        for thing in things {
            if thing.role != "text" && thing.element.is_some() {
                into.push(thing);
            }
            every(&thing.inside, into);
        }
    }
    let plain = |text: &str| crate::seen::squeezed(&crate::seen::tidy(text));
    let mut found: Vec<&Thing> = match Described::read(which) {
        Err(_) => return Vec::new(),
        Ok(Described::Named {
            role,
            name,
            stands,
            holds,
        }) => {
            let name = plain(&name);
            let roles = CALLED
                .iter()
                .find(|(called, _)| *called == role)
                .map_or(&[][..], |(_, roles)| *roles);
            let mut all = Vec::new();
            every(things, &mut all);
            all.retain(|thing| {
                (role.is_empty() || thing.role == role || roles.contains(&thing.role.as_str()))
                    && plain(&thing.name).contains(&name)
                    && stands.iter().all(|stands| {
                        let is = |stands: &str| thing.states.iter().any(|state| state == stands);
                        match stands.as_str() {
                            "not disabled" => !is("disabled"),
                            stands => is(stands),
                        }
                    })
                    && (holds.as_deref()).is_none_or(|holds| {
                        (thing.value.as_deref()).map(plain) == Some(plain(holds))
                    })
            });
            if all.iter().any(|thing| plain(&thing.name) == name) {
                all.retain(|thing| plain(&thing.name) == name);
            }
            all
        }
        Ok(Described::Like(words)) => {
            let like = like(things, &words, 20);
            let best = like.first().map_or(0.0, |(how_well, _)| *how_well);
            like.into_iter()
                .take_while(|(how_well, _)| best >= 0.8 && *how_well > best - 0.02)
                .map(|(_, thing)| thing)
                .collect()
        }
    };
    if found.iter().any(|thing| thing.acts) {
        found.retain(|thing| thing.acts);
    }
    // Of two of one name, one in the other, the inner is what is pressed.
    (found.iter().copied())
        .filter(|thing| {
            let mut within = Vec::new();
            every(&thing.inside, &mut within);
            !found
                .iter()
                .any(|other| within.iter().any(|inner| std::ptr::eq(*inner, *other)))
        })
        .collect()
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
        let line = line(thing, self.asked, self.references);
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
fn line(thing: &Thing, asked: Asked<'_>, references: &mut References) -> String {
    let faint = thing.drawn.is_some_and(|drawn| drawn.same_colour);
    if thing.role == "text" {
        let faint = if faint {
            " (drawn in the colour behind it)"
        } else {
            ""
        };
        return format!("text {}{faint}", quoted(&thing.name));
    }
    let mut line = thing.role.clone();
    if !thing.name.is_empty() {
        let _ = write!(line, " {}", quoted(&cut(&thing.name, LONGEST_NAME)));
        if thing.label {
            line.push_str(" (a name not shown)");
        }
    }
    if let Some(reference) = references.of(thing) {
        let _ = write!(line, " [{reference}]");
        if references.named.len() < MOST_NAMED {
            references.named.push(Named {
                reference,
                role: thing.role.clone(),
                name: cut(&thing.name, LONGEST_NAME),
                value: (thing.value.as_ref()).map(|value| cut(value, LONGEST_NAME)),
                states: thing.states.clone(),
                address: (thing.address.as_ref()).map(|address| {
                    crate::state::told_as(&crate::seen::tidy(address), asked.signed_in)
                }),
            });
        }
    }
    if let Some(value) = &thing.value {
        let _ = write!(line, " holds {}", quoted(&cut(value, LONGEST_NAME)));
    }
    for state in &thing.states {
        let _ = write!(line, ", {state}");
    }
    if let Some(address) = &thing.address {
        let address = within(address, asked);
        let most = if asked.whole {
            usize::MAX
        } else {
            LONGEST_ADDRESS
        };
        let _ = write!(line, " to {}", cut(&address, most));
    }
    line
}

/// `address` as `page` would write it: without the site where that is its own.
fn within(address: &str, asked: Asked<'_>) -> String {
    let page = asked.address;
    let site = |address: &str| -> Option<usize> {
        let after = address.find("://")? + 3;
        Some(after + address[after..].find('/').unwrap_or(address.len() - after))
    };
    let address = crate::state::told_as(&crate::seen::tidy(address), asked.signed_in);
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
    if let Some(says) = thing.says_itself() {
        words(out, says);
    }
    for inner in &thing.inside {
        lines(inner, out);
    }
    if !in_line && !(out.is_empty() || out.ends_with('\n')) {
        out.push('\n');
    }
}
