//! Where in a file something an answer says was read, looked for there.
//!
//! A look at a document, a sheet or a recording asks its model to say where in it each
//! thing it takes stands, by a mark after what it says: `[[report.pdf p. 5: "its words"]]`
//! ([`asked`]). A provider that finds such places itself is asked to, and its adapter
//! writes them as the same mark, so there is one way from there on: the host looks for the
//! words on that page, in the words it read from the file, and writes `[report.pdf p. 5]`
//! in the mark's place. Words found on another page are given that page; words found
//! nowhere are said not to be found.
//!
//! A page of the web that a search found is said by its address, `[[https://a.org/x: "its
//! words"]]`, and is looked for among the pages the session's searches found: its words in
//! what the search was given of it, since the host opened no page itself.
//!
//! What is written `[[` and names no file looked at, and no page where none was searched for,
//! is left as it is: it is the answer's own, a shell's test for one.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use oath_core::citation::{Citation, CitationStanding, MAX_CITED_BYTES, Place};
use oath_core::ids::ArtifactId;
use oath_core::look::{Kind, MARK};

/// The longest a mark may be, in bytes: what is longer is no mark.
const LONGEST: usize = 2_000;

/// The most of a page's title shown where it is cited, in characters.
const LONGEST_TITLE: usize = 60;

/// How many parts, pages or lines of speech, words that go on from one into the next may
/// run over.
const ACROSS: usize = 3;

/// A file its session's model was shown.
#[derive(Debug, Clone)]
pub(crate) struct Looked {
    /// What it is called: its file's name.
    pub(crate) name: String,
    /// Its path in the workspace, where it is a file there.
    pub(crate) path: Option<String>,
    pub(crate) kind: Kind,
    /// Its words, an artifact, where any were read.
    pub(crate) words: Option<ArtifactId>,
    /// When in a recording what was cut out of it for its model begins, where anything was:
    /// what its model says of when in that is so much later in the file.
    begins_at: Option<u64>,
    parts: Arc<OnceLock<Vec<Part>>>,
}

/// A page of a file's words, or a line of what is said in it.
#[derive(Debug)]
struct Part {
    place: Option<Place>,
    /// Its words as they are compared ([`plain`]).
    plain: String,
    words: String,
}

impl Looked {
    pub(crate) fn new(
        name: String,
        path: Option<String>,
        kind: Kind,
        words: Option<ArtifactId>,
    ) -> Self {
        Self {
            name,
            path,
            kind,
            words,
            begins_at: None,
            parts: Arc::new(OnceLock::new()),
        }
    }

    /// It, whose model was given what was cut out of it, from `begins_at`.
    pub(crate) fn cut_from(mut self, begins_at: Option<u64>) -> Self {
        self.begins_at = begins_at;
        self
    }

    /// What it may be called in a mark, and how much later than the mark says a time there is:
    /// by what its cut part is called too.
    fn called_when(&self) -> impl Iterator<Item = (Cow<'_, str>, u64)> {
        let cut = self.begins_at.map(|at| {
            let clock = crate::files::clock(at);
            [self.path.as_deref(), Some(&*self.name)]
                .into_iter()
                .flatten()
                .map(move |name| (Cow::Owned(from(name, &clock)), at))
                .collect::<Vec<_>>()
        });
        self.called()
            .map(|called| (called, 0))
            .chain(cut.into_iter().flatten())
    }

    /// What it may be called in a mark: its path, its name, and the name of the PDF its
    /// pages were given as.
    fn called(&self) -> impl Iterator<Item = Cow<'_, str>> {
        let stem = self
            .name
            .rsplit_once('.')
            .map_or(&*self.name, |(stem, _)| stem);
        [
            self.path.as_deref().map(Cow::Borrowed),
            Some(Cow::Borrowed(&*self.name)),
            Some(Cow::Owned(format!("{stem}.pdf"))),
        ]
        .into_iter()
        .flatten()
    }

    fn parts(&self, read: &dyn Fn(ArtifactId) -> Option<String>) -> &[Part] {
        self.parts.get_or_init(|| {
            self.words
                .and_then(read)
                .map(|words| parted(self.kind, &words))
                .unwrap_or_default()
        })
    }
}

/// Every file with words of its own that a look among `events`, any agent's, was at.
pub(crate) fn looked_at_by_any(events: &[oath_core::event::EventEnvelope]) -> Vec<Looked> {
    use oath_core::event::{ContentRef, DomainEvent};
    let mut looks = std::collections::HashSet::new();
    let mut looked = Vec::new();
    for event in events {
        match &event.payload {
            DomainEvent::ToolCallRequested(requested) if requested.tool_name == "artifact.view" => {
                looks.insert(requested.operation_id);
            }
            DomainEvent::OperationCompleted(done) if looks.contains(&done.operation_id) => {
                let said = match &done.observation {
                    ContentRef::Inline { text, .. } => text,
                    ContentRef::Artifact { digest_text, .. } => digest_text,
                };
                looked.extend(crate::files::looked_at(said));
            }
            _ => {}
        }
    }
    looked
}

/// What a look asks of its model, where `name` has words: to say where in it each thing it
/// takes stands.
///
/// With its words there, where it has any (`worded`): of a recording its model heard for itself
/// there may be none to look for them in.
pub(crate) fn asked(name: &str, kind: Kind, worded: bool) -> Option<String> {
    let place = match kind {
        Kind::Pdf | Kind::Writing => "p. 5",
        Kind::Slides => "slide 5",
        Kind::Sheets => "sheet Costs",
        Kind::Sound | Kind::Video => "4:30",
        Kind::Picture => return None,
    };
    let words = if worded {
        ": \"a few of its words there, as they stand\""
    } else {
        ""
    };
    Some(format!(
        "\nIn an answer that takes something from it, say where after each thing taken: \
         [[{name} {place}{words}]]."
    ))
}

/// What the part cut out of the recording `name` is called, which begins when `clock` says.
pub(crate) fn from(name: &str, clock: &str) -> String {
    format!("{name} from {clock}")
}

/// `words` in the parts its marks set apart, each with where it is.
fn parted(kind: Kind, words: &str) -> Vec<Part> {
    let mut parts: Vec<Part> = Vec::new();
    let mut place = None;
    let mut held = String::new();
    let mut close = |place: &Option<Place>, held: &mut String| {
        if !held.trim().is_empty() {
            parts.push(Part {
                place: place.clone(),
                plain: plain(held),
                words: std::mem::take(held),
            });
        }
        held.clear();
    };
    for line in words.lines() {
        if matches!(kind, Kind::Sound | Kind::Video) {
            // Each line of a recording's begins with when it is said.
            let said = oath_inference::transcription::Line::read(line);
            if let Some(said) = said.into_iter().next() {
                close(&place, &mut held);
                place = Some(Place::Time { millis: said.at });
                held.push_str(unnamed(&said.said));
            }
            continue;
        }
        if let Some(marked) = line
            .strip_prefix(MARK)
            .and_then(|rest| rest.split_once(MARK))
        {
            close(&place, &mut held);
            place = place_of(kind, marked.0.trim());
            continue;
        }
        held.push_str(line);
        held.push('\n');
    }
    close(&place, &mut held);
    parts
}

/// What is said, without who says it: `Speaker 2: `, which stands before each line.
fn unnamed(said: &str) -> &str {
    said.trim_start()
        .strip_prefix("Speaker ")
        .and_then(|rest| rest.split_once(": "))
        .filter(|(who, _)| who.chars().all(|c| c.is_ascii_digit()))
        .map_or(said, |(_, words)| words)
}

/// The place `said` names in a file of `kind`: `p. 5`, `page 5`, `slide 5`,
/// `sheet "Costs"`, `4:30`; the first of a few.
fn place_of(kind: Kind, said: &str) -> Option<Place> {
    let said = said.trim().trim_matches([',', '(', ')']).trim();
    let lower = said.to_lowercase();
    if let Some(rest) = lower.strip_prefix("sheet") {
        let name = said[said.len() - rest.len()..].trim();
        let name = name
            .strip_prefix(['"', '“'])
            .map_or(name, |name| name.split(['"', '”']).next().unwrap_or(name));
        return (!name.is_empty()).then(|| Place::Sheet {
            name: name.to_owned(),
        });
    }
    if matches!(kind, Kind::Sound | Kind::Video) {
        let time = lower.trim_start_matches("at ").trim_matches(['[', ']']);
        let time = time.split(['-', '–', ' ']).next().unwrap_or_default();
        return oath_inference::transcription::Line::read(&format!("[{time}] x"))
            .into_iter()
            .next()
            .filter(|line| line.said == "x")
            .map(|line| Place::Time { millis: line.at });
    }
    let digits: String = lower
        .trim_start_matches(|c: char| c.is_alphabetic() || c == '.' || c == ' ')
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let number = digits.parse().ok().filter(|number| *number > 0)?;
    Some(if kind == Kind::Slides {
        Place::Slide { number }
    } else {
        Place::Page { number }
    })
}

/// `words` as two writings of the same are compared: in small letters, one space wherever
/// there is any, no quotation mark or emphasis, a word parted at a line's end joined, and
/// every kind of dash one.
fn plain(words: &str) -> String {
    let mut out = String::with_capacity(words.len());
    let mut letters = words.chars().peekable();
    while let Some(letter) = letters.next() {
        match letter {
            '"' | '“' | '”' | '„' | '«' | '»' | '\'' | '‘' | '’' | '`' | '*' | '\u{ad}' =>
                {}
            '-' | '‐' | '‑' | '–' | '—' | '−' => {
                if letters.peek() == Some(&'\n') {
                    letters.next();
                } else {
                    out.push('-');
                }
            }
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬀ' => out.push_str("ff"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            letter if letter.is_whitespace() => {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            letter => out.extend(letter.to_lowercase()),
        }
    }
    out.truncate(out.trim_end().len());
    out
}

/// Whether `plain` holds each of `pieces`, in order.
fn holds(plain: &str, pieces: &[String]) -> bool {
    let mut rest = plain;
    pieces.iter().all(|piece| match rest.find(&**piece) {
        Some(at) => {
            rest = &rest[at + piece.len()..];
            true
        }
        None => false,
    })
}

/// The files an answer may say it took something from, and how their words are read.
pub(crate) struct Cites<'c> {
    /// The newest last.
    pub(crate) looked: &'c [Looked],
    /// The pages the session's searches found.
    pub(crate) pages: &'c [crate::searching::Seen],
    pub(crate) read: &'c (dyn Fn(ArtifactId) -> Option<String> + Sync),
}

impl std::fmt::Debug for Cites<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cites")
            .field("looked", &self.looked)
            .finish_non_exhaustive()
    }
}

impl Cites<'_> {
    /// `answer` with each mark in it settled, and what it cites.
    pub(crate) fn settled(&self, answer: &str) -> (String, Vec<Citation>) {
        let mut settling = Settling::default();
        let mut text = settling.push(self, answer);
        text.push_str(&settling.finish());
        (text, settling.cited)
    }

    /// What the mark that says `inside` cites; nothing where it names no file looked at.
    fn of(&self, inside: &str) -> Option<Citation> {
        let quote = inside.find(['"', '“']);
        let (head, words) = match quote {
            Some(at) => {
                let quoted = inside[at..].trim_start_matches(['"', '“']);
                let quoted = quoted.trim_end().trim_end_matches(['"', '”']);
                (&inside[..at], Some(quoted.trim()).filter(|w| !w.is_empty()))
            }
            None => (inside, None),
        };
        // A sheet's name may be quoted too: `sheet "Costs": "words"`.
        let (head, words) = match words.and_then(|words| words.split_once("\": ")) {
            Some((name, rest)) if head.trim_end().to_lowercase().ends_with("sheet") => (
                Cow::Owned(format!("{head}{name}")),
                Some(rest.trim_start_matches(['"', '“'])),
            ),
            _ => (Cow::Borrowed(head), words),
        };
        let head = head.trim().trim_end_matches(':').trim();
        if head.starts_with("https://") || head.starts_with("http://") {
            return self.page_at(head, words);
        }
        let (looked, rest, later) = self
            .looked
            .iter()
            .rev()
            .flat_map(|looked| {
                let names = looked.called_when();
                names.map(move |(called, later)| (looked, called, later))
            })
            .filter_map(|(looked, called, later)| {
                let begins = head.get(..called.len())?;
                let rest = &head[called.len()..];
                (begins.eq_ignore_ascii_case(&called)
                    && !rest.starts_with(|c: char| c.is_alphanumeric() || c == '.' || c == '/'))
                .then_some((looked, rest, later, called.len()))
            })
            .max_by_key(|(.., length)| *length)
            .map(|(looked, rest, later, _)| (looked, rest, later))?;
        let said = place_of(looked.kind, rest).map(|place| match place {
            Place::Time { millis } => Place::Time {
                millis: millis.saturating_add(later),
            },
            place => place,
        });
        let (place, standing) = self.found(looked, said, words);
        Some(Citation {
            name: looked.name.clone(),
            path: looked.path.clone(),
            place,
            words: words.map(bounded),
            standing,
            address: None,
        })
    }

    /// The page at `address`, said to hold `words`; nothing where the session searched for no
    /// page. Its words stand there where the search was given them; where it was not, that
    /// says nothing against them. One no search found is said to be so.
    fn page_at(&self, address: &str, words: Option<&str>) -> Option<Citation> {
        if self.pages.is_empty() {
            return None;
        }
        let address = oath_inference::search::address_of(address)?;
        let same = |one: &str| {
            let bare = |address: &str| {
                let address = address.split('#').next().unwrap_or_default();
                address.trim_end_matches('/').to_owned()
            };
            bare(one) == bare(&address)
        };
        let found: Vec<&crate::searching::Seen> = self
            .pages
            .iter()
            .filter(|page| same(&page.address))
            .collect();
        let said: Vec<String> = words
            .into_iter()
            .flat_map(|words| words.split("..."))
            .flat_map(|words| words.split('…'))
            .map(plain)
            .filter(|piece| !piece.is_empty())
            .collect();
        let stand = !said.is_empty()
            && found
                .iter()
                .flat_map(|page| &page.passages)
                .any(|passage| holds(&plain(passage), &said));
        let host = address
            .split_once("://")
            .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
            .unwrap_or_default()
            .to_owned();
        let title: String = found
            .iter()
            .map(|page| page.title.replace(['[', ']'], ""))
            .find(|title| !title.is_empty())
            .map(|title| title.chars().take(LONGEST_TITLE).collect())
            .unwrap_or_default();
        Some(Citation {
            // Whose page it is stands beside what it calls itself.
            name: if title.is_empty() {
                host
            } else {
                format!("{} ({host})", title.trim())
            },
            path: None,
            address: Some(address),
            place: None,
            words: words.map(bounded),
            standing: if found.is_empty() {
                CitationStanding::NotFound
            } else if stand {
                CitationStanding::Found
            } else {
                CitationStanding::Unchecked
            },
        })
    }

    /// Where `words` stand in `looked`, said to be at `said`, and whether they do.
    fn found(
        &self,
        looked: &Looked,
        said: Option<Place>,
        words: Option<&str>,
    ) -> (Option<Place>, CitationStanding) {
        let parts = looked.parts(self.read);
        let pieces: Vec<String> = words
            .into_iter()
            .flat_map(|words| words.split("..."))
            .flat_map(|words| words.split('…'))
            .map(|piece| {
                plain(unnamed(piece))
                    .trim_matches(|c: char| c.is_whitespace() || matches!(c, '.' | ',' | ';' | ':'))
                    .to_owned()
            })
            .filter(|piece| !piece.is_empty())
            .collect();
        if pieces.is_empty() || parts.is_empty() {
            return (said, CitationStanding::Unchecked);
        }
        // Where it is said to be first, then wherever it is; words that go on from one
        // part into the next last.
        let there = |place: &Option<Place>| near(place.as_ref(), said.as_ref());
        for over in 1..=ACROSS {
            let mut elsewhere = None;
            for window in parts.windows(over) {
                let holding = if over == 1 {
                    holds(&window[0].plain, &pieces)
                } else {
                    let all: Vec<&str> = window.iter().map(|part| &*part.plain).collect();
                    holds(&all.join(" "), &pieces)
                };
                if !holding {
                    continue;
                }
                if said.is_some() && window.iter().any(|part| there(&part.place)) {
                    // A time said is near; the line's own is where it is.
                    let place = match &said {
                        Some(Place::Time { .. }) => window[0].place.clone(),
                        _ => said.clone(),
                    };
                    return (place, CitationStanding::Found);
                }
                elsewhere.get_or_insert_with(|| window[0].place.clone());
            }
            if let Some(place) = elsewhere {
                return (place, CitationStanding::Found);
            }
        }
        // A page with no words to be read, a scan's, says nothing against it.
        let read = said.is_none()
            || parts
                .iter()
                .any(|part| there(&part.place) && !part.words.trim().is_empty());
        let standing = if read {
            CitationStanding::NotFound
        } else {
            CitationStanding::Unchecked
        };
        (said, standing)
    }
}

/// `words`, as many as a citation keeps.
fn bounded(words: &str) -> String {
    let mut end = words.len().min(MAX_CITED_BYTES);
    while !words.is_char_boundary(end) {
        end -= 1;
    }
    words[..end].to_owned()
}

/// Whether what is at `place` is where `said` says: the same page, sheet or slide, or
/// within half a minute of a time.
fn near(place: Option<&Place>, said: Option<&Place>) -> bool {
    match (place, said) {
        (Some(Place::Time { millis: at }), Some(Place::Time { millis: said })) => {
            at.abs_diff(*said) <= 30_000
        }
        (Some(Place::Sheet { name }), Some(Place::Sheet { name: said })) => {
            // `Costs B4`, a cell of it.
            said.len() >= name.len()
                && said
                    .get(..name.len())
                    .is_some_and(|begins| begins.eq_ignore_ascii_case(name))
        }
        (place, said) => place == said,
    }
}

/// An answer's marks settled as it arrives: what is pushed comes out in the same order,
/// a mark held back until it ends.
#[derive(Debug, Default)]
pub(crate) struct Settling {
    held: String,
    /// What the marks so far cite.
    pub(crate) cited: Vec<Citation>,
    /// The last mark written, where nothing but space has been written since.
    last: Option<String>,
}

impl Settling {
    /// What may be shown of `piece`, and of what was held before it.
    pub(crate) fn push(&mut self, cites: &Cites<'_>, piece: &str) -> String {
        if cites.looked.is_empty() && cites.pages.is_empty() {
            return piece.to_owned();
        }
        self.held.push_str(piece);
        let mut out = String::new();
        loop {
            let Some(at) = self.held.find("[[") else {
                // A mark may be about to begin.
                let kept = usize::from(self.held.ends_with('['));
                let shown = self.held.len() - kept;
                self.write(&mut out, shown);
                break;
            };
            self.write(&mut out, at);
            if let Some(end) = self.held.find("]]") {
                let inside = self.held[2..end].to_owned();
                match cites.of(&inside) {
                    Some(citation) => {
                        self.held.drain(..end + 2);
                        let label = citation.to_string();
                        // The same place said twice of one thing is said once.
                        if self.last.as_ref() != Some(&label) {
                            out.push_str(&label);
                            self.cited.push(citation);
                            self.last = Some(label);
                        }
                    }
                    None => self.write(&mut out, 2),
                }
            } else if self.held.len() > LONGEST || self.held.contains("\n\n") {
                self.write(&mut out, 2);
            } else {
                break;
            }
        }
        out
    }

    /// The rest of the answer, once there is no more of it.
    pub(crate) fn finish(&mut self) -> String {
        std::mem::take(&mut self.held)
    }

    /// Move `length` bytes from what is held to `out`.
    fn write(&mut self, out: &mut String, length: usize) {
        if self.held[..length].chars().any(|c| !c.is_whitespace()) {
            self.last = None;
        }
        out.extend(self.held.drain(..length));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = "=== page 1 ===\nOpening words\n\n=== page 2 ===\nCosts rose by \
                          12% in the sec-\nond quarter, and “no one” was sur-\nprised.\n\n\
                          === page 3 === a picture alone\n\n=== page 4 ===\nIt goes on\n\n\
                          === page 5 ===\nfrom one page to the next.\n";

    fn looked(name: &str, kind: Kind) -> Looked {
        Looked::new(
            name.to_owned(),
            Some(format!("docs/{name}")),
            kind,
            Some(ArtifactId::generate()),
        )
    }

    fn settled(looked: &[Looked], words: &str, answer: &str) -> (String, Vec<Citation>) {
        let read = |_| Some(words.to_owned());
        let cites = Cites {
            looked,
            pages: &[],
            read: &read,
        };
        let whole = cites.settled(answer);
        // In pieces of any size it comes out the same.
        for size in [1, 7] {
            let mut settling = Settling::default();
            let letters: Vec<char> = answer.chars().collect();
            let mut text: String = letters
                .chunks(size)
                .map(|piece| settling.push(&cites, &piece.iter().collect::<String>()))
                .collect();
            text.push_str(&settling.finish());
            assert_eq!((text, settling.cited), whole);
        }
        whole
    }

    // A page of the web is cited by its address: its words found where the search was given
    // them, not checked where it was not, and said to be found by no search where none did.
    // Without a search, an address in brackets is the answer's own.
    #[test]
    fn a_page_a_search_found_is_cited_by_its_address() {
        let pages = [crate::searching::Seen {
            address: "https://blog.rust-lang.org/2".into(),
            title: "Announcing Rust [2.0]".into(),
            passages: vec!["Today we release Rust 2.0, the biggest yet.".into()],
        }];
        let cite = |pages: &[crate::searching::Seen], answer: &str| {
            Cites {
                looked: &[],
                pages,
                read: &|_| None,
            }
            .settled(answer)
        };
        let called = "Announcing Rust 2.0 (blog.rust-lang.org)";
        for (mark, standing, said) in [
            (
                "[[https://blog.rust-lang.org/2/#new: \"today we release Rust 2.0\"]]",
                CitationStanding::Found,
                format!("[{called}]"),
            ),
            (
                "[[https://blog.rust-lang.org/2: \"something else\"]]",
                CitationStanding::Unchecked,
                format!("[{called}, not checked]"),
            ),
            (
                "[[https://evil.example/x: \"made up\"]]",
                CitationStanding::NotFound,
                "[evil.example, found by no search]".to_owned(),
            ),
        ] {
            let (text, cited) = cite(&pages, &format!("It is out {mark}."));
            assert_eq!(text, format!("It is out {said}."));
            assert_eq!(cited[0].standing, standing);
            assert!(cited[0].address.is_some());
            let (untouched, none) = cite(&[], &format!("It is out {mark}."));
            assert_eq!((untouched, none.len()), (format!("It is out {mark}."), 0));
        }
    }

    // What a model says of when in a part cut out of a recording is when in the file, by the
    // name the part was given; by the file's own name it is the file's already. Two parts of
    // one file are told apart, and what is said there is looked for where it is.
    #[test]
    fn a_time_in_a_part_cut_out_of_a_recording_is_the_files() {
        let part = |at: u64| looked("talk.mp4", Kind::Video).cut_from(Some(at));
        let parts = [part(125_000), part(3_000_000)];
        let words = "[3:30] Speaker 1: The door opens.\n[50:10] It shuts.\n";
        for (mark, shown, standing) in [
            (
                "[[talk.mp4 from 2:05 1:20: \"the door opens\"]]",
                "[talk.mp4 3:30]",
                CitationStanding::Found,
            ),
            (
                "[[docs/talk.mp4 from 50:00 at 0:10: \"it shuts\"]]",
                "[talk.mp4 50:10]",
                CitationStanding::Found,
            ),
            (
                "[[talk.mp4 3:30: \"the door opens\"]]",
                "[talk.mp4 3:30]",
                CitationStanding::Found,
            ),
        ] {
            let (text, cited) = settled(&parts, words, mark);
            assert_eq!(
                (text.as_str(), cited[0].standing),
                (shown, standing),
                "{mark}"
            );
        }
    }

    // What an answer says it took from a page is looked for there: found as a person would
    // find it, whatever became of its lines, its quotes and its capitals; on another page,
    // it is given that page; nowhere, it is said not to be found; and of a page with no
    // words to be read, that it was not checked.
    #[test]
    fn words_cited_are_looked_for_where_they_are_said_to_be() {
        let files = [looked("report.pdf", Kind::Pdf)];
        for (mark, said) in [
            (
                "[[report.pdf p. 2: \"costs rose by 12% in the second quarter\"]]",
                "[report.pdf p. 2]",
            ),
            (
                "[[docs/report.pdf, page 2: “Costs rose … \"no one\" was surprised.”]]",
                "[report.pdf p. 2]",
            ),
            (
                "[[REPORT.pdf p. 1: \"no one was surprised\"]]",
                "[report.pdf p. 2]",
            ),
            ("[[report.pdf: \"Opening words\"]]", "[report.pdf p. 1]"),
            (
                "[[report.pdf p. 4: \"It goes on from one page to the next\"]]",
                "[report.pdf p. 4]",
            ),
            (
                "[[report.pdf p. 1: \"costs fell\"]]",
                "[report.pdf p. 1, not found there]",
            ),
            (
                "[[report.pdf p. 3: \"a tall ship\"]]",
                "[report.pdf p. 3, not checked]",
            ),
            ("[[report.pdf p. 2]]", "[report.pdf p. 2, not checked]"),
        ] {
            let (text, cited) = settled(&files, REPORT, &format!("So it is {mark}."));
            assert_eq!(text, format!("So it is {said}."), "{mark}");
            assert_eq!(cited.len(), 1);
            assert_eq!(cited[0].path.as_deref(), Some("docs/report.pdf"));
        }
    }

    // What only looks like a mark is the answer's own, and stays as it was written.
    #[test]
    fn what_names_no_file_looked_at_is_left_as_it_is() {
        let files = [looked("report.pdf", Kind::Pdf)];
        for own in [
            "if [[ -f x ]]; then echo \"y\"; fi",
            "a[[0]] and [",
            "[[report.pdfs p. 1: \"Opening words\"]]",
            "[[report.pdf p. 1: \"Opening",
            "[[other.pdf p. 1: \"Opening words\"]]",
        ] {
            let (text, cited) = settled(&files, REPORT, own);
            assert_eq!(text, own);
            assert!(cited.is_empty(), "{own}");
        }
        let none = settled(&[], REPORT, "[[report.pdf p. 1: \"Opening words\"]]");
        assert_eq!(none.0, "[[report.pdf p. 1: \"Opening words\"]]");
    }

    // One place said twice of one thing is said once, and two are two; each in its order.
    #[test]
    fn the_same_place_is_said_once_of_one_thing() {
        let files = [looked("report.pdf", Kind::Pdf)];
        let one = "[[report.pdf p. 1: \"Opening\"]]";
        let two = "[[report.pdf p. 2: \"Costs rose\"]]";
        let (text, cited) = settled(&files, REPORT, &format!("A{one} {one}{two}, and B{one}."));
        assert_eq!(
            text,
            "A[report.pdf p. 1] [report.pdf p. 2], and B[report.pdf p. 1]."
        );
        assert_eq!(cited.len(), 3);
    }

    // A sheet is cited by its name, a slide by its number, a recording by when a thing is
    // said, the time being that of the line that says it; a document whose pages were given
    // as a PDF, by either name.
    #[test]
    fn each_kind_of_file_is_cited_by_its_own_places() {
        let sheets = "=== sheet \"Costs 2026\" ===\nB2\t410\n\n=== sheet \"Notes\" ===\nlate\n";
        let slides = "=== slide 1 ===\nWelcome\n\n=== slide 2 ===\nThe plan\n";
        let speech = "[0:07] Speaker 1: Good morning.\n[4:31] Speaker 2: The lamp is\n\
                      [4:40] Speaker 2: still lit.";
        for (file, kind, words, mark, said) in [
            (
                "costs.xlsx",
                Kind::Sheets,
                sheets,
                "[[costs.xlsx sheet \"Costs 2026\": \"410\"]]",
                "[costs.xlsx sheet Costs 2026]",
            ),
            (
                "costs.xlsx",
                Kind::Sheets,
                sheets,
                "[[costs.xlsx sheet Notes B4: \"late\"]]",
                "[costs.xlsx sheet Notes B4]",
            ),
            (
                "talk.pptx",
                Kind::Slides,
                slides,
                "[[talk.pdf p. 2: \"the plan\"]]",
                "[talk.pptx slide 2]",
            ),
            (
                "call.mp3",
                Kind::Sound,
                speech,
                "[[call.mp3 4:30: \"the lamp is still lit\"]]",
                "[call.mp3 4:31]",
            ),
            (
                "call.mp3",
                Kind::Sound,
                speech,
                "[[call.mp3 [0:20]: \"Speaker 2: the lamp is\"]]",
                "[call.mp3 4:31]",
            ),
        ] {
            let (text, _) = settled(&[looked(file, kind)], words, mark);
            assert_eq!(text, said, "{mark}");
        }
    }
}
