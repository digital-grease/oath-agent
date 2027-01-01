//! The guide, as this build has it: its pages, the sections of each, and where
//! something is said.
//!
//! `guide/` and `examples/` are built into the program, so what a person or their
//! agent reads is what this build does, wherever it is installed and with no
//! network. [`pages`] lists them, [`find_page`] and [`Page::section`] open one, and
//! [`find`] says where words are said, the likeliest first.
//!
//! Its links are written for a page on the web. [`linked`] writes each of the
//! guide's own as its reader follows it: a command in a terminal, a page's name to
//! an agent.

use std::fmt::Write as _;
use std::sync::OnceLock;

macro_rules! built_in {
    ($($name:literal => $path:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../../../", $path)))),*]
    };
}

/// Every page and example, by its name and with its text, in the order the guide's
/// own first page has them.
const FILES: &[(&str, &str)] = built_in![
    "README" => "guide/README.md",
    "install" => "guide/install.md",
    "first-run" => "guide/first-run.md",
    "anthropic-without-a-key" => "guide/anthropic-without-a-key.md",
    "clouds" => "guide/clouds.md",
    "configuration" => "guide/configuration.md",
    "proposals" => "guide/proposals.md",
    "shell" => "guide/shell.md",
    "editor" => "guide/editor.md",
    "files" => "guide/files.md",
    "web-search" => "guide/web-search.md",
    "browser" => "guide/browser.md",
    "agent-programs" => "guide/agent-programs.md",
    "local-models" => "guide/local-models.md",
    "sandbox" => "guide/sandbox.md",
    "data" => "guide/data.md",
    "headless" => "guide/headless.md",
    "troubleshooting" => "guide/troubleshooting.md",
    "questions" => "guide/questions.md",
    "examples/README" => "examples/README.md",
    "examples/config.toml" => "examples/config.toml",
    "examples/models.toml" => "examples/models.toml",
    "examples/credentials.toml" => "examples/credentials.toml",
    "examples/harness.toml" => "examples/harness.toml",
    "examples/eval.toml" => "examples/eval.toml",
    "examples/integrations/antigravity.toml" => "examples/integrations/antigravity.toml",
    "examples/integrations/any-agent.toml" => "examples/integrations/any-agent.toml",
    "examples/integrations/tracker.toml" => "examples/integrations/tracker.toml",
    "examples/policies/ask-before-commands.toml" => "examples/policies/ask-before-commands.toml",
    "examples/profiles/reviewer.toml" => "examples/profiles/reviewer.toml",
    "examples/themes/dusk.toml" => "examples/themes/dusk.toml",
    "examples/plugins/exporter/plugin.toml" => "examples/plugins/exporter/plugin.toml",
    "examples/plugins/exporter/bin/exporter" => "examples/plugins/exporter/bin/exporter",
];

/// The name of the page that lists the others.
pub const INDEX: &str = "README";

/// One page of the guide, or one example.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// What it is opened by: `shell`, or `examples/config.toml`.
    pub name: &'static str,
    /// Its first heading, or its name where it is an example.
    pub title: String,
    /// All of it, as it was written.
    pub text: &'static str,
    /// Its parts, in order: what stands before its first heading below the title,
    /// and what stands under each.
    pub sections: Vec<Section>,
}

/// One part of a page: a heading, and what stands under it until the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Its heading; the page's title for what stands before the first below it.
    pub heading: String,
    /// What a link names it by: `where-every-file-lives`. Empty for the first.
    pub anchor: String,
    /// How deep its heading is: 1 for the page's own, 2 for a part, 3 for a part of one.
    pub depth: usize,
    /// Its text, its heading's line with it.
    pub text: &'static str,
}

impl Page {
    fn read(name: &'static str, text: &'static str) -> Self {
        let written = is_written(name);
        let mut title = name.to_owned();
        let mut sections: Vec<(usize, Section)> = vec![(
            0,
            Section {
                heading: String::new(),
                anchor: String::new(),
                depth: 1,
                text: "",
            },
        )];
        let (mut at, mut fenced) = (0, false);
        for line in text.split_inclusive('\n') {
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
            }
            if written
                && !fenced
                && let Some((depth, heading)) = heading(line)
            {
                if depth == 1 {
                    title = plain(heading);
                } else {
                    sections.push((
                        at,
                        Section {
                            heading: plain(heading),
                            anchor: anchor(heading),
                            depth,
                            text: "",
                        },
                    ));
                }
            }
            at += line.len();
        }
        sections[0].1.heading.clone_from(&title);
        let ends: Vec<usize> = (sections.iter().skip(1).map(|(at, _)| *at))
            .chain([text.len()])
            .collect();
        Self {
            name,
            title,
            text,
            sections: sections
                .into_iter()
                .zip(ends)
                .map(|((from, section), to)| Section {
                    text: &text[from..to],
                    ..section
                })
                .collect(),
        }
    }

    /// The part a person or an agent asked for: by its anchor, by its heading, or by
    /// the only one whose heading holds every word of `asked`. With what stands under
    /// the headings below its own.
    #[must_use]
    pub fn section(&self, asked: &str) -> Option<&'static str> {
        let at = self.position(asked)?;
        let depth = self.sections[at].depth;
        let below = self.sections[at + 1..]
            .iter()
            .take_while(|section| section.depth > depth)
            .map(|section| section.text.len())
            .sum::<usize>();
        // The parts lie one after another in the page's text.
        let from = self.sections[..at]
            .iter()
            .map(|section| section.text.len())
            .sum::<usize>();
        let of = if at == 0 { 0 } else { below };
        Some(&self.text[from..from + self.sections[at].text.len() + of])
    }

    fn position(&self, asked: &str) -> Option<usize> {
        let wanted = anchor(asked);
        if let Some(at) = self.sections.iter().position(|s| s.anchor == wanted) {
            return Some(at);
        }
        let words = words(asked);
        if words.is_empty() {
            return None;
        }
        let mut holding = self.sections.iter().enumerate().filter(|(_, section)| {
            let heading = self::words(&section.heading);
            words.iter().all(|word| heading.contains(word))
        });
        let (at, _) = holding.next()?;
        holding.next().is_none().then_some(at)
    }
}

/// Whether the file `name` names is written to be read, and is no example whose `#` begins a
/// comment.
fn is_written(name: &str) -> bool {
    !name.starts_with("examples/") || name.ends_with("README")
}

/// Every page, then every example.
#[must_use]
pub fn pages() -> &'static [Page] {
    static PAGES: OnceLock<Vec<Page>> = OnceLock::new();
    PAGES.get_or_init(|| {
        FILES
            .iter()
            .map(|(name, text)| Page::read(name, text))
            .collect()
    })
}

/// The page `asked` names, with or without its `.md`, its folder or its capitals; or the
/// only one whose name begins so.
#[must_use]
pub fn find_page(asked: &str) -> Option<&'static Page> {
    let asked = asked.trim().trim_start_matches("./");
    let asked = asked.strip_prefix("guide/").unwrap_or(asked);
    let asked = asked.strip_suffix(".md").unwrap_or(asked);
    let asked = asked.strip_prefix("../").unwrap_or(asked).to_lowercase();
    if asked.is_empty() {
        return None;
    }
    // A folder is opened by its first page.
    let asked = if asked.trim_end_matches('/') == "examples" {
        "examples/readme".to_owned()
    } else {
        asked
    };
    let called = |page: &&Page| page.name.to_lowercase() == asked;
    if let Some(page) = pages().iter().find(called) {
        return Some(page);
    }
    let mut begins = pages()
        .iter()
        .filter(|page| page.name.to_lowercase().starts_with(&asked));
    let page = begins.next()?;
    begins.next().is_none().then_some(page)
}

/// Where something is said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The page's name.
    pub page: &'static str,
    /// The part's heading.
    pub heading: String,
    /// The part's anchor, empty for what stands before the first.
    pub anchor: String,
    /// The paragraph, the item or the row that says it, on one line.
    pub words: String,
}

impl Said {
    /// What it is opened by: `shell#themes`.
    #[must_use]
    pub fn at(&self) -> String {
        if self.anchor.is_empty() {
            self.page.to_owned()
        } else {
            format!("{}#{}", self.page, self.anchor)
        }
    }
}

/// One paragraph, item or row, and the words it is found by.
struct Passage {
    page: &'static str,
    heading: String,
    anchor: String,
    line: String,
    words: Vec<String>,
    /// Those of the heading it stands under, which says what it is about.
    heading_words: Vec<String>,
    /// Those of its page's title, which count for less.
    title: Vec<String>,
}

fn passages() -> &'static [Passage] {
    static PASSAGES: OnceLock<Vec<Passage>> = OnceLock::new();
    PASSAGES.get_or_init(|| {
        let mut all = Vec::new();
        for page in pages() {
            for section in &page.sections {
                for line in blocks(section.text, is_written(page.name)) {
                    all.push(Passage {
                        page: page.name,
                        heading: section.heading.clone(),
                        anchor: section.anchor.clone(),
                        words: words(&line),
                        heading_words: words(&section.heading),
                        title: words(&page.title),
                        line,
                    });
                }
            }
        }
        all
    })
}

/// Words that people ask for one thing by, whichever of them the guide uses.
const ALIKE: &[&[&str]] = &[
    &[
        "cost",
        "spend",
        "spent",
        "price",
        "money",
        "pay",
        "charge",
        "bill",
        "budget",
        "dollar",
        "expensive",
        "cheap",
        "cheaper",
        "cheapest",
        "dearest",
    ],
    &[
        "limit", "cap", "most", "maximum", "max", "bound", "restrict",
    ],
    &[
        "delete",
        "remove",
        "forget",
        "erase",
        "uninstall",
        "withdraw",
    ],
    &["stop", "cancel", "end", "interrupt", "quit", "kill"],
    &["permission", "allow", "approve", "ask", "grant", "trust"],
    &["key", "credential", "token", "password", "secret"],
    &["login", "sign", "account"],
    &["theme", "color", "colour", "dark", "light", "look"],
    &["conversation", "session", "transcript", "chat", "history"],
    &["internet", "web", "online", "network", "site", "website"],
    &[
        "store",
        "save",
        "keep",
        "kept",
        "where",
        "location",
        "folder",
        "directory",
    ],
    &["notify", "notification", "bell", "alert", "sound"],
    &["picture", "image", "photo", "screenshot"],
    &["recording", "audio", "video", "voice"],
    &["undo", "revert", "restore", "back"],
    &["worker", "child", "subagent", "delegate"],
    &["slow", "fast", "speed", "quick"],
    &["think", "reason", "effort"],
    &["setting", "configure", "option", "config", "setup"],
    &["error", "fail", "problem", "wrong", "broken", "trouble"],
];

/// Words a question is made with and is not about, passed over where it has any other: a guide
/// says few of them, so they would seem to say much.
const OF_A_QUESTION: &[&str] = &[
    "a", "about", "an", "and", "any", "are", "be", "can", "could", "did", "do", "does", "don",
    "for", "from", "get", "give", "have", "how", "i", "if", "in", "is", "it", "its", "just", "ll",
    "m", "make", "me", "much", "my", "of", "on", "one", "oath", "please", "re", "s", "should",
    "so", "some", "t", "tell", "that", "the", "them", "then", "there", "they", "this", "to", "too",
    "want", "was", "way", "what", "when", "which", "who", "why", "will", "with", "would", "you",
    "your",
];

/// How much of a word's weight one like it counts for.
const LIKENESS: f64 = 0.6;

/// A word asked for: its root, and those of the words like it.
struct Asked {
    root: String,
    alike: Vec<String>,
}

impl Asked {
    fn of(root: String) -> Self {
        let alike = ALIKE
            .iter()
            .map(|group| group.iter().map(|word| root_of(word)).collect::<Vec<_>>())
            .filter(|group| group.contains(&root))
            .flatten()
            .collect();
        Self { root, alike }
    }

    /// How much of this word's weight `words` say: all of it where it is among them, and a part
    /// where one like it is.
    fn said_by(&self, words: &[String]) -> f64 {
        if words.contains(&self.root) {
            1.0
        } else if self.alike.iter().any(|one| words.contains(one)) {
            LIKENESS
        } else {
            0.0
        }
    }
}

/// Where `asked` is said, the likeliest first and at most `most`, each part of a page once: a
/// word few places say counts for more than one that many do, so nobody need leave out the
/// small ones.
#[must_use]
pub fn find(asked: &str, most: usize) -> Vec<Said> {
    let mut asked = spelled(asked);
    // A verb of two words is a noun of one: what says how to *back up* is headed *Backup*.
    let joined: Vec<String> = asked.windows(2).map(<[String]>::concat).collect();
    if asked.iter().any(|w| !OF_A_QUESTION.contains(&w.as_str())) {
        asked.retain(|word| !OF_A_QUESTION.contains(&word.as_str()));
    }
    let asked = asked.iter().chain(&joined);
    let mut asked: Vec<String> = asked.map(|word| root_of(word)).collect();
    asked.sort();
    asked.dedup();
    let asked: Vec<Asked> = asked.into_iter().map(Asked::of).collect();
    let all = passages();
    // How rare each word is, over every passage.
    let weights: Vec<f64> = asked
        .iter()
        .map(|word| {
            let holding = all
                .iter()
                .filter(|p| {
                    [&p.words, &p.heading_words, &p.title]
                        .into_iter()
                        .any(|of| word.said_by(of) > 0.0)
                })
                .count();
            #[allow(clippy::cast_precision_loss)] // Some hundreds of passages.
            let (all, holding) = (all.len() as f64, holding as f64);
            if holding == 0.0 {
                0.0
            } else {
                (1.0 + all / holding).ln()
            }
        })
        .collect();
    let mut found: Vec<(f64, usize)> = all
        .iter()
        .enumerate()
        .filter_map(|(at, passage)| {
            let score: f64 = asked
                .iter()
                .zip(&weights)
                .map(|(word, weight)| {
                    // A heading that says it is what the passage is about, whether or not the
                    // passage says it again.
                    let heading = word.said_by(&passage.heading_words);
                    let said = (word.said_by(&passage.words))
                        .max(heading)
                        .max(word.said_by(&passage.title) * 0.5);
                    weight * (said + heading * 0.5)
                })
                .sum();
            // Of two that say it alike the shorter is about it, and a page says more of a
            // thing than an example does.
            #[allow(clippy::cast_precision_loss)] // A paragraph's words.
            let long = (passage.words.len() as f64 / 60.0).min(3.0);
            let written = if is_written(passage.page) { 1.0 } else { 0.9 };
            let score = score * written / (1.0 + 0.1 * long);
            (score > 0.0).then_some((score, at))
        })
        .collect();
    found.sort_by(|(a, at), (b, bt)| b.total_cmp(a).then(at.cmp(bt)));
    // What says a good part of what the best does, and no tail of one small word; and of a part
    // that says it more than once, where it says most of it.
    let best = found.first().map_or(0.0, |(score, _)| *score);
    let mut parts = std::collections::BTreeSet::new();
    found
        .into_iter()
        .take_while(|(score, _)| *score >= best * 0.5)
        .filter(|(_, at)| parts.insert((all[*at].page, &all[*at].anchor)))
        .take(most)
        .map(|(_, at)| Said {
            page: all[at].page,
            heading: all[at].heading.clone(),
            anchor: all[at].anchor.clone(),
            words: all[at].line.clone(),
        })
        .collect()
}

/// `text`, a page's of the name `page` or a part of it, each link written out: one to another of
/// the guide's pages as `follow` says it is followed, given `shell` or `shell#themes`, and one to
/// the web by its address.
#[must_use]
pub fn linked(page: &str, text: &str, follow: impl Fn(&str) -> String) -> String {
    let folder = page.rsplit_once('/').map_or("", |(folder, _)| folder);
    let mut out = String::with_capacity(text.len());
    let mut fenced = false;
    // A link may be broken over two lines, its address after the break.
    let mut rest = text;
    while !rest.is_empty() {
        let at_line_start = out.is_empty() || out.ends_with('\n');
        if at_line_start && rest.trim_start_matches(' ').starts_with("```") {
            fenced = !fenced;
        }
        let line_ends = rest.find('\n').map_or(rest.len(), |at| at + 1);
        if fenced {
            out.push_str(&rest[..line_ends]);
            rest = &rest[line_ends..];
            continue;
        }
        let Some(middle) = rest.find("](").filter(|at| *at < line_ends) else {
            out.push_str(&rest[..line_ends]);
            rest = &rest[line_ends..];
            continue;
        };
        let opened = rest[..middle].rfind('[');
        let closed = rest[middle..].find(')').map(|at| middle + at);
        let to = closed.and_then(|closed| goes_to(page, folder, &rest[middle + 2..closed]));
        // The words may have begun on the line before.
        let begins = opened.or_else(|| {
            let line = out[..out.len() - usize::from(out.ends_with('\n'))].rfind('\n');
            out.rfind('[')
                .filter(|at| line.is_none_or(|line| *at > line))
                .map(|_| usize::MAX)
        });
        match (begins, closed, to) {
            (Some(begins), Some(closed), Some(to)) => {
                if begins == usize::MAX {
                    if let Some(at) = out.rfind('[') {
                        out.remove(at);
                    }
                    out.push_str(&rest[..middle]);
                } else {
                    out.push_str(&rest[..begins]);
                    out.push_str(&rest[begins + 1..middle]);
                }
                let _ = match to {
                    Goes::Within(to) => write!(out, " ({})", follow(&to)),
                    Goes::Web(address) => write!(out, " ({address})"),
                };
                rest = &rest[closed + 1..];
            }
            _ => {
                out.push_str(&rest[..middle + 2]);
                rest = &rest[middle + 2..];
            }
        }
    }
    out
}

/// Where a link goes.
enum Goes<'t> {
    /// To another of the guide's: a page and a part.
    Within(String),
    /// To the web, at its address.
    Web(&'t str),
}

/// What a link of `page` written `to` opens.
fn goes_to<'t>(page: &str, folder: &str, to: &'t str) -> Option<Goes<'t>> {
    if to.contains(char::is_whitespace) {
        return None;
    }
    if to.contains("://") {
        return Some(Goes::Web(to));
    }
    let (file, part) = to.split_once('#').unwrap_or((to, ""));
    let name = if file.is_empty() {
        page.to_owned()
    } else {
        // From where the page is: `guide/` holds the pages, and beside it is `examples/`.
        let from = if folder.is_empty() { "guide" } else { folder };
        let mut at: Vec<&str> = from.split('/').collect();
        for part in file.split('/') {
            match part {
                "." | "" => {}
                ".." => {
                    at.pop()?;
                }
                part => at.push(part),
            }
        }
        let path = at.join("/");
        let path = path.strip_prefix("guide/").unwrap_or(&path);
        let path = path.strip_suffix(".md").unwrap_or(path);
        // A folder of examples is opened by its first page.
        let of = format!("{path}/");
        match pages().iter().find(|page| page.name == path) {
            Some(page) => page.name.to_owned(),
            None if pages().iter().any(|page| page.name.starts_with(&of)) => {
                format!("{}/README", path.split('/').next()?)
            }
            None => return None,
        }
    };
    Some(Goes::Within(if part.is_empty() {
        name
    } else {
        format!("{name}#{part}")
    }))
}

/// A heading's depth and its words, where `line` is one.
fn heading(line: &str) -> Option<(usize, &str)> {
    let depth = line.bytes().take_while(|byte| *byte == b'#').count();
    let words = line.get(depth..)?.strip_prefix(' ')?.trim();
    (1..=6).contains(&depth).then_some((depth, words))
}

/// Words with no mark of code or of weight about them.
fn plain(text: &str) -> String {
    text.replace(['`', '*'], "")
}

/// What a link names a heading by, as the web's pages of it do: its letters and digits in
/// small letters, a hyphen for each space.
fn anchor(heading: &str) -> String {
    heading
        .trim()
        .trim_start_matches('#')
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            '-' | '_' => Some(c),
            c if c.is_alphanumeric() => Some(c),
            _ => None,
        })
        .collect()
}

/// How much `asked` is said by each of `all`, texts as [`words`] has them: nothing where none of its
/// words is, and more for a word that few of them say.
pub(crate) fn how_said(asked: &str, all: &[Vec<String>]) -> Vec<f64> {
    let mut asked: Vec<String> = spelled(asked);
    if asked.iter().any(|w| !OF_A_QUESTION.contains(&w.as_str())) {
        asked.retain(|word| !OF_A_QUESTION.contains(&word.as_str()));
    }
    let mut score = vec![0.0; all.len()];
    let roots: std::collections::BTreeSet<String> = asked.iter().map(|w| root_of(w)).collect();
    for word in roots.into_iter().map(Asked::of) {
        let said: Vec<f64> = all.iter().map(|words| word.said_by(words)).collect();
        let holding = said.iter().filter(|said| **said > 0.0).count();
        #[allow(clippy::cast_precision_loss)] // Some hundreds of texts.
        let weight = (1.0 + all.len() as f64 / holding.max(1) as f64).ln();
        for (score, said) in score.iter_mut().zip(said) {
            *score += weight * said;
        }
    }
    score
}

/// The roots of `text`'s words.
pub(crate) fn words(text: &str) -> Vec<String> {
    spelled(text).iter().map(|word| root_of(word)).collect()
}

/// The words of `text`, in small letters: a key as `max_cost` whole, and its parts too, since
/// a person asks for either.
fn spelled(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for word in text
        .to_lowercase()
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
    {
        if word.contains('_') {
            out.extend(
                word.split('_')
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned),
            );
        }
        out.push(word.to_owned());
    }
    out
}

/// What `word` and its other forms have in common, so that each finds the others: `model` and
/// `models`, `search` and `searching`, `stop` and `stopped`.
fn root_of(word: &str) -> String {
    let mut root = word;
    for ending in ["ing", "ed", "es", "s"] {
        if let Some(rest) = word.strip_suffix(ending)
            && rest.len() >= 3
            && rest.is_ascii()
        {
            root = rest;
            break;
        }
    }
    if root.len() > 3
        && let Some(rest) = root.strip_suffix('e')
    {
        root = rest;
    }
    let mut ends = root.chars().rev();
    match (ends.next(), ends.next()) {
        (Some(last), Some(before)) if last == before && root.len() > 3 && last.is_ascii() => {
            root[..root.len() - 1].to_owned()
        }
        _ => root.to_owned(),
    }
}

/// The paragraphs, items, rows and lines of code of `text`, each on one line. Of an example,
/// where `written` is false, a comment and what it is about are one.
fn blocks(text: &str, written: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut open = false;
    let mut fenced = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("```") {
            (fenced, open) = (!fenced, false);
            continue;
        }
        if line.is_empty() || (written && !fenced && heading(line).is_some()) {
            open = false;
            continue;
        }
        let row = written && !fenced && line.starts_with('|');
        if row && line.chars().all(|c| "|-: ".contains(c)) {
            // The rule under a table's head, which is no row either.
            out.pop();
            continue;
        }
        let begins = row
            || (written && fenced)
            || line.starts_with("- ")
            || line
                .split_once(". ")
                .is_some_and(|(number, _)| number.parse::<u32>().is_ok());
        match out.last_mut() {
            Some(last) if open && !begins => {
                last.push(' ');
                last.push_str(line);
            }
            _ => out.push(line.to_owned()),
        }
        open = !row && !(written && fenced);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn files(dir: &Path, all: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, all);
            } else {
                let at = path.strip_prefix(root()).unwrap();
                all.push(at.to_str().unwrap().to_owned());
            }
        }
    }

    // A page or an example added beside the others and not built in would be missing from
    // every oath installed.
    #[test]
    fn every_page_and_example_there_is_is_built_in_as_it_is_written() {
        let mut there = Vec::new();
        files(&root().join("guide"), &mut there);
        files(&root().join("examples"), &mut there);
        there.sort();
        let mut built: Vec<String> = pages()
            .iter()
            .map(|page| match page.name.strip_prefix("examples/") {
                Some("README") => "examples/README.md".to_owned(),
                Some(_) => page.name.to_owned(),
                None => format!("guide/{}.md", page.name),
            })
            .collect();
        for (page, file) in pages().iter().zip(&built) {
            assert_eq!(
                std::fs::read_to_string(root().join(file)).unwrap(),
                page.text,
                "{file}"
            );
        }
        built.sort();
        assert_eq!(built, there);
    }

    // Every link of the guide's to another of its pages, or to a part of one, opens it.
    #[test]
    fn every_link_within_the_guide_opens_the_page_and_the_part_it_names() {
        let mut followed = 0;
        for page in pages().iter().filter(|page| is_written(page.name)) {
            let seen = std::cell::RefCell::new(Vec::new());
            let read = linked(page.name, page.text, |to| {
                seen.borrow_mut().push(to.to_owned());
                String::new()
            });
            assert!(
                !read.contains("]("),
                "{} has a link that goes nowhere: {read}",
                page.name
            );
            for to in seen.into_inner() {
                followed += 1;
                let (name, part) = to.split_once('#').unwrap_or((&to, ""));
                let there = find_page(name).unwrap_or_else(|| panic!("{}: {to}", page.name));
                assert_eq!(there.name, name);
                assert!(
                    part.is_empty() || there.sections.iter().any(|s| s.anchor == part),
                    "{} links {to}, and has no such part",
                    page.name
                );
            }
        }
        assert!(followed > 60, "{followed}");
    }

    // The parts of a page are all of it, one after another, and no two are called alike.
    #[test]
    fn the_parts_of_a_page_are_the_whole_of_it_and_each_is_opened_by_its_heading() {
        for page in pages() {
            let parts: String = page.sections.iter().map(|s| s.text).collect();
            assert_eq!(parts, page.text, "{}", page.name);
            for section in page.sections.iter().skip(1) {
                let by_anchor = page.section(&section.anchor).unwrap();
                assert!(by_anchor.starts_with(section.text), "{}", section.heading);
                assert_eq!(page.section(&section.heading), Some(by_anchor));
            }
            let anchors: std::collections::BTreeSet<_> =
                page.sections.iter().map(|s| &s.anchor).collect();
            assert_eq!(anchors.len(), page.sections.len(), "{}", page.name);
        }
        let troubles = find_page("troubleshooting").unwrap();
        assert!(
            troubles
                .section("every file")
                .unwrap()
                .starts_with("## Where every file lives")
        );
        assert_eq!(
            find_page("shell").unwrap().section("the"),
            None,
            "more than one says so"
        );
        assert_eq!(troubles.section(""), Some(troubles.sections[0].text));
        // A `#` of an example begins a comment, and no part.
        assert_eq!(find_page("examples/config.toml").unwrap().sections.len(), 1);
    }

    #[test]
    fn a_page_is_opened_by_its_name_however_it_is_written() {
        for asked in [
            "shell",
            "Shell",
            "shell.md",
            "guide/shell.md",
            " shell ",
            "she",
        ] {
            assert_eq!(find_page(asked).map(|p| p.name), Some("shell"), "{asked}");
        }
        assert_eq!(
            find_page("../examples/README.md").map(|p| p.name),
            Some("examples/README")
        );
        assert_eq!(
            find_page("examples/").map(|p| p.name),
            Some("examples/README")
        );
        assert_eq!(
            find_page("a").map(|p| p.name),
            None,
            "two begin with it, and neither is taken"
        );
        assert!(find_page("").is_none() && find_page("nothing").is_none());
    }

    // What a person asks in their own words is found where it is said.
    #[test]
    fn what_is_asked_in_ones_own_words_is_found_where_it_is_said() {
        for (asked, at) in [
            ("max_cost", "configuration#configtoml"),
            (
                "how do I limit what a turn costs",
                "configuration#configtoml",
            ),
            ("ollama", "local-models"),
            ("where is my conversation stored", "data"),
            ("change the theme colours", "shell#themes"),
            ("back up my sessions", "data#backup-and-restore"),
            ("a passkey for a site", "browser#where-you-are-signed-in"),
            ("neovim", "editor#neovim"),
            ("exit code for a refused key", "headless"),
            ("notify me when it finishes", "shell"),
            ("stop it spending so much", "questions#how-do-i-stop-it"),
            ("cap my turns at two dollars", "configuration#configtoml"),
            ("delete a conversation", "data"),
            ("why can't it reach the internet", "questions#why-cant-it"),
        ] {
            let found = find(asked, 5);
            assert!(
                found.iter().any(|said| said.at().starts_with(at)),
                "{asked}: {:?}",
                found.iter().map(Said::at).collect::<Vec<_>>()
            );
        }
        assert!(find("", 5).is_empty());
        assert!(find("zyzzyva", 5).is_empty());
        assert_eq!(find("the", 3).len(), 3);
    }

    #[test]
    fn a_link_is_written_as_its_reader_follows_it_and_one_to_the_web_by_its_address() {
        let read = |text: &str| linked("clouds", text, |to| format!("`oath guide {to}`"));
        assert_eq!(
            read("see [the\nshell](shell.md#themes), [here](#google) and [x](https://x.example)"),
            "see the\nshell (`oath guide shell#themes`), here (`oath guide clouds#google`) and \
             x (https://x.example)"
        );
        assert_eq!(
            read("```\n[a](shell.md)\n```\n[a](../examples/integrations)"),
            "```\n[a](shell.md)\n```\na (`oath guide examples/README`)"
        );
    }
}
