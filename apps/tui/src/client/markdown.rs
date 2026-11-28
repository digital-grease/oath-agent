//! An answer's Markdown, drawn rather than shown (after the client was found
//! blocky: `##`, backticks and fences reached the screen as typed).
//!
//! [`render`] turns an answer's text into the lines the client draws and
//! the runs of them drawn in an element of their own: a heading, strong
//! and emphasized words, code within a line, a block of code beside a
//! gutter, a quote, a rule, a list's items and a link. It reads the common
//! forms a model writes and nothing more; whatever it does not read stays
//! as it was written, so nothing a model said is lost. It never fails, and
//! an answer still arriving is drawn as far as it goes, a block of code not
//! yet closed drawn as code.
//!
//! ```text
//! What I changed                     ← a heading, bold
//!   • src/calc.py: add now ...       ← a list's item, its marker drawn
//!   │ def add(a, b):                 ← a block of code beside its gutter
//! ```

use unicode_width::UnicodeWidthStr as _;

use crate::theme::Element;

/// A run of one line of a message drawn in an element of its own, its
/// characters `start..end` of that line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StyleSpan {
    /// The message's line.
    pub line: usize,
    /// Its first character.
    pub start: usize,
    /// The character after its last.
    pub end: usize,
    /// The element it is drawn in.
    pub element: Element,
}

/// What a line's rows after its first begin with, so a wrapped item or
/// line of code stays beside its marker or gutter: its text, and the
/// element it is drawn in, `None` for the message's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hang {
    /// The message's line.
    pub line: usize,
    /// What its rows after the first begin with.
    pub pad: String,
    /// The element the pad is drawn in.
    pub element: Option<Element>,
}

/// An answer drawn: its lines, the runs drawn in elements of their own,
/// and how its wrapped lines hang.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rendered {
    /// Its lines, joined by newlines.
    pub text: String,
    /// The runs drawn in elements of their own.
    pub spans: Vec<StyleSpan>,
    /// How its wrapped lines hang.
    pub hangs: Vec<Hang>,
}

/// The indent of a list's item, a quote and a block of code, before its
/// marker or gutter.
const INDENT: &str = "  ";

/// The gutter beside a block of code and a quote.
const GUTTER: &str = "│ ";

/// A rule's length, in columns.
const RULE: usize = 40;

/// `source`, an answer's Markdown, drawn.
#[must_use]
pub fn render(source: &str) -> Rendered {
    let mut out = Out::default();
    let mut fence: Option<(char, usize)> = None;
    for raw in source.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some((mark, length)) = fence {
            if closes(line, mark, length) {
                fence = None;
            } else {
                out.code(line);
            }
            continue;
        }
        if let Some(opened) = opens(line) {
            fence = Some(opened);
            continue;
        }
        let trimmed = line.trim_start_matches(' ');
        let indent = line.len() - trimmed.len();
        if trimmed.trim().is_empty() {
            out.blank();
            continue;
        }
        if let Some(content) = heading(trimmed) {
            out.heading(content);
        } else if rule(trimmed) {
            out.rule();
        } else if let Some(content) = trimmed.strip_prefix('>') {
            out.quote(content.strip_prefix(' ').unwrap_or(content));
        } else if let Some(content) = bullet(trimmed) {
            out.item(indent, "• ", content);
        } else if let Some((number, content)) = ordered(trimmed) {
            out.item(indent, &format!("{number}. "), content);
        } else {
            out.plain(line);
        }
    }
    // A trailing blank line draws nothing.
    while out.lines.last().is_some_and(String::is_empty) && out.lines.len() > 1 {
        out.lines.pop();
    }
    Rendered {
        text: out.lines.join("\n"),
        spans: out.spans,
        hangs: out.hangs,
    }
}

/// The fence a line opens a block of code with: three or more backticks
/// or tildes, a language after them or not.
fn opens(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let mark = trimmed.chars().next().filter(|c| *c == '`' || *c == '~')?;
    let length = trimmed.chars().take_while(|c| *c == mark).count();
    // A backtick fence's language holds no backtick.
    (length >= 3 && !(mark == '`' && trimmed[length..].contains('`'))).then_some((mark, length))
}

/// Whether `line` closes a block of code its fence of `mark`, `length`
/// long, opened.
fn closes(line: &str, mark: char, length: usize) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= length && trimmed.chars().all(|c| c == mark)
}

/// A heading's words, its marks and closing marks taken off.
fn heading(line: &str) -> Option<&str> {
    let level = line.chars().take_while(|c| *c == '#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = &line[level..];
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    let words = rest.trim();
    let words = words.trim_end_matches('#').trim_end();
    Some(words)
}

/// Whether `line` is a rule: three or more of `-`, `*` or `_`, spaces
/// between them or not.
fn rule(line: &str) -> bool {
    let marks: Vec<char> = line.chars().filter(|c| !c.is_whitespace()).collect();
    marks.len() >= 3 && matches!(marks[0], '-' | '*' | '_') && marks.iter().all(|c| *c == marks[0])
}

/// A list item's words, after `-`, `*` or `+` and a space.
fn bullet(line: &str) -> Option<&str> {
    let mut chars = line.chars();
    let mark = chars.next()?;
    (matches!(mark, '-' | '*' | '+') && chars.next() == Some(' ')).then(|| line[2..].trim_start())
}

/// A numbered item's number and words, after `1.` or `1)` and a space.
fn ordered(line: &str) -> Option<(&str, &str)> {
    let digits = line.chars().take_while(char::is_ascii_digit).count();
    if digits == 0 || digits > 9 {
        return None;
    }
    let rest = &line[digits..];
    let after = rest.strip_prefix('.').or_else(|| rest.strip_prefix(')'))?;
    after
        .starts_with(' ')
        .then(|| (&line[..digits], after.trim_start()))
}

/// The lines being drawn, and their runs.
#[derive(Default)]
struct Out {
    lines: Vec<String>,
    spans: Vec<StyleSpan>,
    hangs: Vec<Hang>,
}

impl Out {
    fn at(&self) -> usize {
        self.lines.len()
    }

    /// A blank line, never two together.
    fn blank(&mut self) {
        if self.lines.last().is_some_and(|line| !line.is_empty()) {
            self.lines.push(String::new());
        }
    }

    fn span(&mut self, start: usize, end: usize, element: Element) {
        if end > start {
            self.spans.push(StyleSpan {
                line: self.at(),
                start,
                end,
                element,
            });
        }
    }

    fn hang(&mut self, pad: String, element: Option<Element>) {
        self.hangs.push(Hang {
            line: self.at(),
            pad,
            element,
        });
    }

    /// A line of code, beside its gutter.
    fn code(&mut self, line: &str) {
        let gutter = format!("{INDENT}{GUTTER}");
        let width = gutter.chars().count();
        self.span(0, width, Element::Gutter);
        self.span(width, width + line.chars().count(), Element::CodeBlock);
        self.hang(gutter.clone(), Some(Element::Gutter));
        self.lines.push(format!("{gutter}{line}"));
    }

    fn heading(&mut self, words: &str) {
        let mut text = String::new();
        let inner = inline(words, &mut text);
        let end = text.chars().count();
        self.span(0, end, Element::Heading);
        for (start, end, element) in inner {
            self.span(start, end, element);
        }
        self.lines.push(text);
    }

    fn rule(&mut self) {
        self.span(0, RULE, Element::Gutter);
        self.lines.push("─".repeat(RULE));
    }

    fn quote(&mut self, words: &str) {
        let gutter = format!("{INDENT}{GUTTER}");
        let width = gutter.chars().count();
        let mut text = gutter.clone();
        let inner = inline(words, &mut text);
        self.span(0, width, Element::Gutter);
        let end = text.chars().count();
        self.span(width, end, Element::Emphasis);
        for (start, end, element) in inner {
            self.span(start, end, element);
        }
        self.hang(gutter, Some(Element::Gutter));
        self.lines.push(text);
    }

    /// A list's item at `indent` spaces, behind `marker`.
    fn item(&mut self, indent: usize, marker: &str, words: &str) {
        let lead = format!("{INDENT}{}{marker}", " ".repeat(indent));
        let mut text = lead.clone();
        let inner = inline(words, &mut text);
        for (start, end, element) in inner {
            self.span(start, end, element);
        }
        self.hang(" ".repeat(lead.width()), None);
        self.lines.push(text);
    }

    fn plain(&mut self, line: &str) {
        let mut text = String::new();
        let inner = inline(line, &mut text);
        for (start, end, element) in inner {
            self.span(start, end, element);
        }
        self.lines.push(text);
    }
}

/// `words` drawn onto the end of `out`, and the runs of it drawn in
/// elements of their own, by character within `out`.
fn inline(words: &str, out: &mut String) -> Vec<(usize, usize, Element)> {
    let chars: Vec<char> = words.chars().collect();
    let mut spans = Vec::new();
    let mut at = 0;
    let mut written = out.chars().count();
    let put = |out: &mut String, text: &str, written: &mut usize| {
        out.push_str(text);
        *written += text.chars().count();
    };
    while at < chars.len() {
        let c = chars[at];
        // An escaped mark is itself.
        if c == '\\' && chars.get(at + 1).is_some_and(char::is_ascii_punctuation) {
            put(out, &chars[at + 1].to_string(), &mut written);
            at += 2;
            continue;
        }
        if c == '`' {
            let run = chars[at..].iter().take_while(|c| **c == '`').count();
            if let Some(close) = closing_run(&chars, at + run, '`', run) {
                let mut code: String = chars[at + run..close].iter().collect();
                if code.len() > 1 && code.starts_with(' ') && code.ends_with(' ') {
                    code = code[1..code.len() - 1].to_owned();
                }
                let start = written;
                put(out, &code, &mut written);
                spans.push((start, written, Element::Code));
                at = close + run;
                continue;
            }
            put(out, &"`".repeat(run), &mut written);
            at += run;
            continue;
        }
        if c == '*' && opens_emphasis(&chars, at) {
            let run = chars[at..].iter().take_while(|x| **x == c).count().min(3);
            let strong = run >= 2;
            let width = if strong { 2 } else { 1 };
            if let Some(close) = closing_emphasis(&chars, at + width, c, width) {
                let inner: String = chars[at + width..close].iter().collect();
                let start = written;
                let mut piece = String::new();
                let nested = inline(&inner, &mut piece);
                for (s, e, element) in nested {
                    spans.push((start + s, start + e, element));
                }
                put(out, &piece, &mut written);
                spans.push((
                    start,
                    written,
                    if strong {
                        Element::Strong
                    } else {
                        Element::Emphasis
                    },
                ));
                at = close + width;
                continue;
            }
        }
        if c == '['
            && let Some((text, url, next)) = link(&chars, at)
        {
            let start = written;
            let mut piece = String::new();
            let nested = inline(&text, &mut piece);
            for (s, e, element) in nested {
                spans.push((start + s, start + e, element));
            }
            put(out, &piece, &mut written);
            spans.push((start, written, Element::Link));
            if !url.is_empty() && piece != url {
                let start = written;
                put(out, &format!(" ({url})"), &mut written);
                spans.push((start, written, Element::Gutter));
            }
            at = next;
            continue;
        }
        if c == '<'
            && let Some(close) = chars[at + 1..].iter().position(|c| *c == '>')
        {
            let inner: String = chars[at + 1..at + 1 + close].iter().collect();
            if inner.starts_with("http://") || inner.starts_with("https://") {
                let start = written;
                put(out, &inner, &mut written);
                spans.push((start, written, Element::Link));
                at += close + 2;
                continue;
            }
        }
        put(out, &c.to_string(), &mut written);
        at += 1;
    }
    spans
}

/// Where a run of exactly `run` `mark`s closes, from `from`.
fn closing_run(chars: &[char], from: usize, mark: char, run: usize) -> Option<usize> {
    let mut at = from;
    while at < chars.len() {
        if chars[at] == mark {
            let length = chars[at..].iter().take_while(|c| **c == mark).count();
            if length == run {
                return Some(at);
            }
            at += length;
        } else {
            at += 1;
        }
    }
    None
}

/// Whether the star at `at` can open emphasis: one not followed by a
/// space. Only stars are read as emphasis: a model writes emphasis with
/// them, and an underscore is far likelier a name's, `snake_case` or
/// `__init__`, which stays as it is.
fn opens_emphasis(chars: &[char], at: usize) -> bool {
    let run = chars[at..].iter().take_while(|c| **c == '*').count();
    chars.get(at + run).is_some_and(|c| !c.is_whitespace())
}

/// Where emphasis of `width` `mark`s opened before `from` closes: a run of
/// that many marks after no space.
fn closing_emphasis(chars: &[char], from: usize, mark: char, width: usize) -> Option<usize> {
    let mut at = from;
    while at + width <= chars.len() {
        if chars[at..at + width].iter().all(|c| *c == mark)
            && at > from
            && !chars[at - 1].is_whitespace()
            && chars.get(at + width) != Some(&mark)
        {
            return Some(at);
        }
        // Code within emphasis is skipped whole.
        if chars[at] == '`' {
            let run = chars[at..].iter().take_while(|c| **c == '`').count();
            if let Some(close) = closing_run(chars, at + run, '`', run) {
                at = close + run;
                continue;
            }
        }
        at += 1;
    }
    None
}

/// A link at `at`, `[words](url)`: its words, its address and where it
/// ends.
fn link(chars: &[char], at: usize) -> Option<(String, String, usize)> {
    let close = at + 1 + chars[at + 1..].iter().position(|c| *c == ']')?;
    if chars.get(close + 1) != Some(&'(') {
        return None;
    }
    let end = close + 2 + chars[close + 2..].iter().position(|c| *c == ')')?;
    let text: String = chars[at + 1..close].iter().collect();
    let url: String = chars[close + 2..end].iter().collect();
    if url.contains(char::is_whitespace) && !url.contains('"') {
        return None;
    }
    let url = url.split_whitespace().next().unwrap_or_default().to_owned();
    Some((text, url, end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(rendered: &Rendered) -> Vec<(usize, String, Element)> {
        let lines: Vec<&str> = rendered.text.split('\n').collect();
        rendered
            .spans
            .iter()
            .map(|span| {
                let text: String = lines[span.line]
                    .chars()
                    .skip(span.start)
                    .take(span.end - span.start)
                    .collect();
                (span.line, text, span.element)
            })
            .collect()
    }

    // What a model writes in Markdown is drawn, its marks taken off and its
    // words kept.
    #[test]
    fn an_answers_markdown_is_drawn_its_marks_taken_off_and_its_words_kept() {
        let drawn = render(
            "The test was `test_add`: **add** subtracted.\n\n## What I changed\n\n\
             - `src/calc.py`: *now* adds.\n- nothing else\n\n```python\ndef add(a, b):\n    return a + b\n```\n\
             1. first\n> a quote\n\n---\nSee [the docs](https://example.com/x).",
        );
        assert_eq!(
            drawn.text,
            "The test was test_add: add subtracted.\n\nWhat I changed\n\n  • src/calc.py: now adds.\n  \
             • nothing else\n\n  │ def add(a, b):\n  │     return a + b\n  1. first\n  │ a quote\n\n\
             ────────────────────────────────────────\nSee the docs (https://example.com/x)."
        );
        let found = runs(&drawn);
        for expected in [
            (0, "test_add", Element::Code),
            (0, "add", Element::Strong),
            (2, "What I changed", Element::Heading),
            (4, "src/calc.py", Element::Code),
            (4, "now", Element::Emphasis),
            (7, "  │ ", Element::Gutter),
            (7, "def add(a, b):", Element::CodeBlock),
            (8, "    return a + b", Element::CodeBlock),
            (10, "a quote", Element::Emphasis),
            (13, "the docs", Element::Link),
            (13, " (https://example.com/x)", Element::Gutter),
        ] {
            let expected = (expected.0, expected.1.to_owned(), expected.2);
            assert!(found.contains(&expected), "{expected:?} in {found:#?}");
        }
        assert!(drawn.hangs.iter().any(|h| h.line == 4 && h.pad == "    "));
        assert!(
            drawn
                .hangs
                .iter()
                .any(|h| h.line == 7 && h.pad == "  │ " && h.element == Some(Element::Gutter))
        );
    }

    // What the renderer does not read stays as written: a name with
    // underscores, a lone backtick or star, a table's pipes, an unclosed
    // emphasis; and an escaped mark is itself.
    #[test]
    fn what_is_not_markdown_stays_as_it_was_written() {
        for kept in [
            "snake_case_name and __init__",
            "_not emphasis_ and __not strong__",
            "a lone ` backtick",
            "2 * 3 = 6",
            "| a | b |",
            "an *unclosed emphasis",
            "C:\\path",
        ] {
            assert_eq!(render(kept).text, kept, "{kept}");
        }
        assert_eq!(render("\\*not emphasis\\*").text, "*not emphasis*");
        assert_eq!(render("a__b__c").text, "a__b__c");
    }

    // An answer still arriving is drawn as far as it goes: a block of code
    // not yet closed is drawn as code.
    #[test]
    fn a_block_of_code_not_yet_closed_is_drawn_as_code() {
        let drawn = render("Here:\n```rust\nfn main() {");
        assert_eq!(drawn.text, "Here:\n  │ fn main() {");
        assert!(
            drawn
                .spans
                .iter()
                .any(|s| s.line == 1 && s.element == Element::CodeBlock)
        );
    }

    // Blank lines never come two together, and none ends the answer.
    #[test]
    fn blank_lines_come_one_at_a_time_and_none_ends_an_answer() {
        assert_eq!(render("a\n\n\n\nb\n\n").text, "a\n\nb");
    }
}
