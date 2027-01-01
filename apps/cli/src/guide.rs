//! `oath guide`: the guide this build has, read where oath is.
//!
//! The pages are the host's ([`oath_runtime::guide`]). In a terminal one is drawn as the
//! full-screen client draws an answer, each link the command that opens it, each row of a table
//! an entry of its own so that a long one is read at any width, and what is longer than the
//! screen goes to a pager. Written anywhere else it is the page as it is, its Markdown whole.

use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write as _};

use clap::Args;
use oath_runtime::guide::{self, Page};
use oath_tui::client::markdown;
use oath_tui::theme::Element;

use crate::CliError;

/// The most places a search shows. **Provisional**: about a screen of them.
const MOST_FOUND: usize = 8;

/// The widest a page is drawn, since a longer line is hard to follow.
const WIDEST: usize = 100;

/// The most of what a place says that a search shows, in characters.
const SHOWN: usize = 300;

#[derive(Debug, Args)]
pub(crate) struct GuideArgs {
    /// The page, and one part of it after `#`: `shell`, or `shell#themes`. The
    /// list of pages with none.
    page: Option<String>,

    /// One part of the page, by its heading or by words only its heading has.
    #[arg(requires = "page")]
    part: Vec<String>,

    /// Where these words are said, the likeliest places first.
    #[arg(long, value_name = "WORDS", num_args = 1.., conflicts_with_all = ["page", "part"])]
    find: Vec<String>,

    /// The page as it was written, in Markdown, in a terminal too.
    #[arg(long)]
    plain: bool,
}

pub(crate) fn run(args: &GuideArgs) -> Result<(), CliError> {
    let drawn = std::io::stdout().is_terminal() && !args.plain;
    let size = drawn
        .then(|| rustix::termios::tcgetwinsize(std::io::stdout()).ok())
        .flatten()
        .filter(|size| size.ws_col > 0 && size.ws_row > 0);
    let width = size.map_or(80, |size| usize::from(size.ws_col).clamp(20, WIDEST));
    let text = shown(args, drawn.then_some(width), drawn && colors())?;
    let rows = size.map_or(usize::MAX, |size| usize::from(size.ws_row));
    if drawn && text.lines().count() >= rows && paged(&text) {
        return Ok(());
    }
    print!("{text}");
    Ok(())
}

/// What `args` asks for, drawn `width` wide, or as it was written where there is none.
fn shown(args: &GuideArgs, width: Option<usize>, color: bool) -> Result<String, CliError> {
    if !args.find.is_empty() {
        return found(&args.find.join(" "), width.unwrap_or(usize::MAX), color);
    }
    let (page, part) = asked(args)?;
    let text = match part.as_deref() {
        Some(part) => page.section(part).ok_or_else(|| no_part(page, part))?,
        None => page.text,
    };
    let Some(width) = width.filter(|_| !is_example(page)) else {
        return Ok(text.to_owned());
    };
    let mut shown = draw(page.name, text, width, color);
    if page.name == guide::INDEX && part.is_none() {
        shown.push_str(
            "\noath guide <page> opens one, oath guide <page> <part> a part of it, and\n\
             oath guide --find <words> says where something is said.\n",
        );
    }
    Ok(shown)
}

/// The page `args` names, and the part of it: after a `#`, or in the words after the page's name.
fn asked(args: &GuideArgs) -> Result<(&'static Page, Option<String>), CliError> {
    let asked = args.page.as_deref().unwrap_or(guide::INDEX);
    let (name, part) = asked.split_once('#').unwrap_or((asked, ""));
    let page = guide::find_page(name).ok_or_else(|| {
        let names: Vec<&str> = guide::pages()
            .iter()
            .map(|page| page.name)
            .filter(|name| *name != guide::INDEX && !name.contains('/'))
            .collect();
        CliError::Usage(format!(
            "the guide has no page `{}`; it has {}, and examples. `oath guide --find <words>` \
             says where something is said",
            oath_core::text::reveal(name),
            names.join(", ")
        ))
    })?;
    let words = args.part.join(" ");
    let part = if part.is_empty() { &words } else { part };
    Ok((page, Some(part.to_owned()).filter(|part| !part.is_empty())))
}

fn no_part(page: &Page, part: &str) -> CliError {
    let parts: Vec<String> = page
        .sections
        .iter()
        .skip(1)
        .map(|section| format!("`{}`", section.heading))
        .collect();
    CliError::Usage(if parts.is_empty() {
        format!("`{}` has no parts: open all of it", page.name)
    } else {
        format!(
            "no one part of `{}` is called `{}`; it has {}",
            page.name,
            oath_core::text::reveal(part),
            parts.join(", ")
        )
    })
}

/// Where `asked` is said: each place, the command that opens it, and what it says there.
fn found(asked: &str, width: usize, color: bool) -> Result<String, CliError> {
    let places = guide::find(asked, MOST_FOUND);
    if places.is_empty() {
        return Err(CliError::Usage(format!(
            "the guide does not say `{}`: try other words, or `oath guide` for its pages",
            oath_core::text::reveal(asked)
        )));
    }
    let mut out = String::new();
    for said in places {
        let head = format!("oath guide {}   {}", said.at(), said.heading);
        let _ = writeln!(out, "{}", styled(&head, "1", color));
        let words = guide::linked(said.page, &said.words, |to| format!("oath guide {to}"));
        let words = words
            .trim_matches(|c| c == '|' || c == ' ')
            .replace(" | ", ": ")
            .replace(['`', '*'], "");
        let mut shown: String = words.chars().take(SHOWN).collect();
        if shown.len() < words.len() {
            shown.push_str("...");
        }
        for (_, row, pad) in wrapped(&format!("  {shown}"), width, "  ") {
            let _ = writeln!(out, "{pad}{}", row.trim_end());
        }
        out.push('\n');
    }
    Ok(out)
}

/// Whether `page` is a file of settings, to be read and copied as it is.
fn is_example(page: &Page) -> bool {
    page.name.starts_with("examples/") && !page.name.ends_with("README")
}

/// `text`, the page `name`'s or a part of it, drawn `width` wide.
fn draw(name: &str, text: &str, width: usize, color: bool) -> String {
    let text = guide::linked(name, text, |to| format!("`oath guide {to}`"));
    let drawn = markdown::render(&joined(&entries(&text)));
    let mut out = String::new();
    for (at, line) in drawn.text.split('\n').enumerate() {
        let pad = drawn
            .hangs
            .iter()
            .find(|hang| hang.line == at)
            .map_or("", |hang| hang.pad.as_str());
        let spans: Vec<_> = drawn.spans.iter().filter(|span| span.line == at).collect();
        // Each row says which character of the line it begins with, so a run is found on it.
        for (from, row, pad) in wrapped(line, width, pad) {
            let mut run = String::new();
            let mut last = None;
            out.push_str(pad);
            for (index, c) in row.trim_end().chars().enumerate() {
                let code = spans
                    .iter()
                    .rev()
                    .find(|span| (span.start..span.end).contains(&(from + index)))
                    .and_then(|span| code_of(span.element));
                if code != last {
                    out.push_str(&styled(&run, last.unwrap_or_default(), color));
                    run.clear();
                    last = code;
                }
                run.push(c);
            }
            out.push_str(&styled(&run, last.unwrap_or_default(), color));
            out.push('\n');
        }
    }
    out
}

/// `line` in rows of at most `width` columns, broken between words alone, each row after the first
/// behind `pad`: each with the character of the line it begins with, itself, and what stands
/// before it. An address longer than a row stays whole, for the terminal to break and a person to
/// copy.
fn wrapped<'p>(line: &str, width: usize, pad: &'p str) -> Vec<(usize, String, &'p str)> {
    let mut rows = Vec::new();
    let (mut row, mut from, mut at) = (String::new(), 0, 0);
    let mut before = "";
    for word in line.split_inclusive(' ') {
        let long = before.chars().count() + row.chars().count() + word.trim_end().chars().count();
        if long > width && !row.trim().is_empty() {
            rows.push((from, std::mem::take(&mut row), before));
            (from, before) = (at, pad);
        }
        row.push_str(word);
        at += word.chars().count();
    }
    rows.push((from, row, before));
    rows
}

/// What a run drawn as `element` is written in: a terminal's own bold, italics, underline and
/// colour, which each terminal draws as its person chose.
const fn code_of(element: Element) -> Option<&'static str> {
    match element {
        Element::Heading | Element::Strong => Some("1"),
        Element::Emphasis => Some("3"),
        Element::Link => Some("4"),
        Element::Code => Some("36"),
        _ => None,
    }
}

fn styled(text: &str, code: &str, color: bool) -> String {
    if color && !text.is_empty() && !code.is_empty() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

/// Whether a terminal is to be drawn in more than letters: not where `NO_COLOR` is set, nor on
/// one that says it can do no more.
fn colors() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|set| set.is_empty())
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

/// `text`'s tables as entries: the first cell of a row in strong letters, and each other below
/// it by its column's name. Drawn as a table, the guide's own would have a few letters a line.
fn entries(text: &str) -> String {
    let mut out = String::new();
    let mut head: Vec<String> = Vec::new();
    let mut fenced = false;
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        if fenced || !line.starts_with('|') {
            head.clear();
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if is_rule(line) {
            continue;
        }
        if lines.peek().is_some_and(|next| is_rule(next)) {
            head = cells(line);
            continue;
        }
        let row = cells(line);
        let Some((first, rest)) = row.split_first() else {
            continue;
        };
        let _ = writeln!(out, "- {first}");
        for (at, cell) in rest.iter().enumerate().filter(|(_, cell)| !cell.is_empty()) {
            // One other cell needs no name; more are told apart by theirs.
            let _ = match head.get(at + 1).filter(|_| rest.len() > 1) {
                Some(name) => writeln!(out, "  - {}: {cell}", name.to_lowercase()),
                None => writeln!(out, "  - {cell}"),
            };
        }
    }
    out
}

/// Whether `line` is the rule under a table's head.
fn is_rule(line: &str) -> bool {
    line.starts_with('|') && line.contains('-') && line.chars().all(|c| "|-: ".contains(c))
}

/// A row's cells: a bar within one is written `\|`.
fn cells(line: &str) -> Vec<String> {
    let line = line.trim().trim_start_matches('|');
    let line = line.strip_suffix('|').unwrap_or(line);
    line.replace("\\|", "\u{0}")
        .split('|')
        .map(|cell| cell.trim().replace('\u{0}', "|"))
        .collect()
}

/// `text` with each paragraph and item on one line: it was broken for whoever reads the file.
fn joined(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let (mut fenced, mut open) = (false, false);
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            (fenced, open) = (!fenced, false);
            out.push(line.to_owned());
            continue;
        }
        let begins = trimmed.starts_with("- ")
            || trimmed.starts_with('#')
            || trimmed.starts_with('>')
            || trimmed
                .split_once(". ")
                .is_some_and(|(number, _)| number.parse::<u32>().is_ok());
        match out.last_mut() {
            Some(last) if open && !trimmed.is_empty() && !begins => {
                last.push(' ');
                last.push_str(trimmed);
            }
            _ => out.push(line.to_owned()),
        }
        open = !fenced && !trimmed.is_empty() && !trimmed.starts_with('#');
    }
    out.join("\n")
}

/// Show `text` in the person's pager; false where there is none, or they want none.
fn paged(text: &str) -> bool {
    let chosen = std::env::var("PAGER").ok();
    let mut words = chosen.as_deref().unwrap_or("less").split_whitespace();
    let Some(program) = words.next().filter(|program| *program != "cat") else {
        return false;
    };
    // `less` shows colours, leaves what was read on the screen, and ends at once where all of it
    // fits, unless the person has settings of their own for it.
    let mut run = std::process::Command::new(program);
    run.args(words).stdin(std::process::Stdio::piped());
    if std::env::var_os("LESS").is_none() {
        run.env("LESS", "FRX");
    }
    let Ok(mut pager) = run.spawn() else {
        return false;
    };
    if let Some(mut to) = pager.stdin.take() {
        // One closed before its end was read as far as was wanted.
        let _ = to.write_all(text.as_bytes());
    }
    let _ = pager.wait();
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> GuideArgs {
        #[derive(clap::Parser)]
        struct Of {
            #[command(flatten)]
            guide: GuideArgs,
        }
        <Of as clap::Parser>::try_parse_from(std::iter::once(&"guide").chain(words))
            .unwrap()
            .guide
    }

    // Nothing of a page is lost where it is drawn, and no line of it is wider than the terminal
    // but one with a word that is.
    #[test]
    fn every_page_drawn_says_every_word_it_has_at_any_width() {
        for page in guide::pages().iter().filter(|page| !is_example(page)) {
            for width in [40, 100] {
                let drawn = draw(page.name, page.text, width, false);
                let words = |text: &str| -> Vec<String> {
                    text.split(|c: char| !c.is_alphanumeric())
                        .filter(|word| !word.is_empty())
                        .map(str::to_lowercase)
                        .collect()
                };
                let mut there = std::collections::BTreeMap::<String, usize>::new();
                for word in words(&drawn) {
                    *there.entry(word).or_default() += 1;
                }
                let linked = guide::linked(page.name, page.text, str::to_owned);
                let mut head = false;
                for line in linked.lines() {
                    // A table's head is said by its rows, and a fence's language by nothing.
                    if line.starts_with('|') && !head || line.trim_start().starts_with("```") {
                        head = line.starts_with('|');
                        continue;
                    }
                    head = line.starts_with('|');
                    for word in words(&line.replace(['`', '*'], "")) {
                        assert!(
                            there.contains_key(&word),
                            "{} lost `{word}`: {line}",
                            page.name
                        );
                    }
                }
                assert!(!drawn.contains("\x1b"), "no colour was asked for");
                for line in drawn.lines().filter(|line| line.chars().count() > width) {
                    assert!(
                        line.split_whitespace()
                            .any(|w| w.chars().count() > width / 2),
                        "{} at {width}: {line}",
                        page.name
                    );
                }
            }
        }
    }

    #[test]
    fn a_page_a_part_and_a_search_are_shown_and_what_is_not_there_says_what_is() {
        let shown = |words: &[&str]| shown(&args(words), Some(90), false);
        let list = shown(&[]).unwrap();
        assert!(list.contains("The shell (oath guide shell):"), "{list}");
        assert!(list.ends_with("says where something is said.\n"), "{list}");
        for words in [
            &["data#backup-and-restore"][..],
            &["data", "backup", "restore"],
        ] {
            assert!(
                shown(words).unwrap().starts_with("Backup and restore\n"),
                "{words:?}"
            );
        }
        let rows = shown(&["troubleshooting", "provider fails"]).unwrap();
        assert!(
            rows.contains("  • AUTHENTICATION\n    • check the credential"),
            "{rows}"
        );
        let found = shown(&["--find", "neovim"]).unwrap();
        assert!(found.starts_with("oath guide editor#neovim"), "{found}");
        // An example is as it is, to be copied.
        let example = shown(&["examples/models.toml"]).unwrap();
        assert_eq!(
            example,
            guide::find_page("examples/models.toml").unwrap().text
        );
        for (words, says) in [
            (&["nothing"][..], "it has install, first-run"),
            (&["shell", "the"], "`Themes`"),
            (&["--find", "zyzzyva"], "try other words"),
        ] {
            let why = shown(words).unwrap_err().to_string();
            assert!(why.contains(says), "{why}");
        }
        // Written elsewhere than to a terminal, a page is its own Markdown.
        let plain = super::shown(&args(&["shell"]), None, false).unwrap();
        assert_eq!(plain, guide::find_page("shell").unwrap().text);
    }
}
