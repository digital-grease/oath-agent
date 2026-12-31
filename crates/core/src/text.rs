//! Characters a person cannot see, paths shortened for display, and the
//! difference a person reviews between two versions of a text.
//!
//! One table, [`INVISIBLE`], names every character outside Unicode's `Cc`
//! that a person cannot see or that reorders what they see: the
//! bidirectional embeddings, overrides and isolates, the zero-width and
//! invisible formatting characters, the tag block and the supplementary
//! variation selectors. Two functions read it, and nothing else decides
//! what is hidden:
//!
//! * [`reveal`], for a person: every character of the set, `Cc` included,
//!   written as its escape (`\u{202E}`), so nothing a person reads can hide
//!   from them, end the line it is on, move their cursor or make another
//!   line look like the host's. Wherever text is shown to a person, it is
//!   revealed, never stripped.
//! * [`strip_invisible`], for a model: the same set removed, but for `Cc`'s
//!   tab and line breaks, which every text has. The one split every adapter
//!   renders through calls it (`oath-inference`'s `wire`), so no source can
//!   be missed.
//!
//! The zero-width joiners (U+200C, U+200D), the left-to-right and
//! right-to-left marks (U+200E, U+200F) and the basic variation selectors
//! (U+FE00 to U+FE0F) are kept by both, since Persian, the Indic scripts and
//! emoji need them and none reorders or hides text by itself.
//!
//! Commodity code with no dependency: a table of ranges and a linear look,
//! since the table is nine entries long.

use std::borrow::Cow;

/// Every character outside `Cc` that [`reveal`] escapes and
/// [`strip_invisible`] removes, as inclusive ranges of code points, in order.
pub const INVISIBLE: &[(u32, u32)] = &[
    // SOFT HYPHEN: shown by no renderer unless a line breaks at it.
    (0x00AD, 0x00AD),
    // MONGOLIAN VOWEL SEPARATOR, formerly a space of no width.
    (0x180E, 0x180E),
    // ZERO WIDTH SPACE.
    (0x200B, 0x200B),
    // The bidirectional embeddings and overrides: LRE, RLE, PDF, LRO, RLO.
    (0x202A, 0x202E),
    // WORD JOINER and the invisible operators: function application,
    // invisible times, separator and plus.
    (0x2060, 0x2064),
    // The bidirectional isolates: LRI, RLI, FSI, PDI.
    (0x2066, 0x2069),
    // ZERO WIDTH NO-BREAK SPACE, the byte order mark.
    (0xFEFF, 0xFEFF),
    // The tag block, which spells text no renderer shows.
    (0xE0000, 0xE007F),
    // The supplementary variation selectors.
    (0xE0100, 0xE01EF),
];

/// Whether `c` is one of [`INVISIBLE`]'s characters: outside `Cc`.
#[must_use]
pub fn is_invisible(c: char) -> bool {
    let code = u32::from(c);
    INVISIBLE
        .iter()
        .any(|&(first, last)| (first..=last).contains(&code))
}

/// Whether [`reveal`] writes `c` as its escape: a `Cc` control character, or
/// one of [`INVISIBLE`]'s.
#[must_use]
pub fn is_revealed(c: char) -> bool {
    c.is_control() || is_invisible(c)
}

/// Whether [`strip_invisible`] removes `c`: every character [`reveal`]
/// escapes but `Cc`'s tab and line breaks, line feed, line tabulation, form
/// feed, carriage return and next line.
///
/// `Cc`'s line breaks are the `Cc` characters Unicode's line breaking
/// algorithm classes as mandatory breaks (`BK`, `CR`, `LF`, `NL`). A form
/// feed is still a page break in old source files, and none of them, nor the
/// tab, reorders or hides text.
#[must_use]
pub fn is_stripped(c: char) -> bool {
    is_revealed(c) && !matches!(c, '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | '\u{85}')
}

/// `text` as a person may be shown it: every character of the set written
/// as its escape, the tab, line feed and carriage return as `\t`, `\n` and
/// `\r`, every other as `\u{` its code point in upper-case hexadecimal `}`,
/// so the text reads as one line and hides nothing. Borrowed when there is
/// nothing to escape.
///
/// A backslash is not escaped: what is revealed reads as more than it was,
/// never as less, and a path or a pattern stays readable.
#[must_use]
pub fn reveal(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_revealed) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        push_revealed(&mut out, c);
    }
    Cow::Owned(out)
}

/// `text` between quotes as [`reveal`] shows it, in the letters it is written
/// in, a quote within it as `\"`. Rust's own `{:?}` is for code: it writes the
/// vowel signs of Hindi, Thai and other scripts as numbers, which neither a
/// person nor a model reads as words.
#[must_use]
pub fn quoted(text: &str) -> String {
    format!("\"{}\"", reveal(text).replace('"', "\\\""))
}

/// `word` as a shell reads it, for a command printed for a person to run:
/// as it is when it holds only what no shell treats specially and does not
/// begin with `=`, which `zsh` expands to a command's path; otherwise
/// single-quoted, each quote and each backslash in it written outside the
/// quotes, as `\'` and `\\`. `sh`, `bash`, `zsh` and `fish` all read that as
/// the word. A backslash is never put inside the quotes: `fish` alone reads
/// `\'` and `\\` there as escapes, so a word holding `\'` quoted the usual
/// POSIX way would close `fish`'s quote early, and what followed would run,
/// a name a folder or a file was given becoming a command. Reveal `word`
/// first ([`reveal`]), so what is printed hides nothing.
#[must_use]
pub fn shell_word(word: &str) -> String {
    if !word.is_empty()
        && !word.starts_with('=')
        && word.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '-' | '.' | '/' | ':' | '=' | '@' | ',' | '+')
        })
    {
        return word.to_owned();
    }
    let mut quoted = String::with_capacity(word.len() + 2);
    let mut run = String::new();
    let close = |quoted: &mut String, run: &mut String| {
        quoted.push('\'');
        quoted.push_str(run);
        quoted.push('\'');
        run.clear();
    };
    for c in word.chars() {
        if matches!(c, '\'' | '\\') {
            if !run.is_empty() {
                close(&mut quoted, &mut run);
            }
            quoted.push('\\');
            quoted.push(c);
        } else {
            run.push(c);
        }
    }
    if !run.is_empty() || quoted.is_empty() {
        close(&mut quoted, &mut run);
    }
    quoted
}

/// `text` as [`reveal`] shows it, but its line feeds and tabs kept, for text
/// shown on lines of its own: a display's text, a file. A carriage return is
/// still escaped, since it would let a line write over the one before it.
#[must_use]
pub fn reveal_keeping_lines(text: &str) -> Cow<'_, str> {
    if !text
        .chars()
        .any(|c| is_revealed(c) && !matches!(c, '\n' | '\t'))
    {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if matches!(c, '\n' | '\t') {
            out.push(c);
        } else {
            push_revealed(&mut out, c);
        }
    }
    Cow::Owned(out)
}

fn push_revealed(out: &mut String, c: char) {
    match c {
        '\t' => out.push_str("\\t"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        c if is_revealed(c) => {
            use std::fmt::Write as _;
            let _ = write!(out, "\\u{{{:X}}}", u32::from(c));
        }
        c => out.push(c),
    }
}

/// `text` with every character [`is_stripped`] names removed, and how many
/// were. Borrowed when there was none.
#[must_use]
pub fn strip_invisible(text: &str) -> (Cow<'_, str>, usize) {
    let removed = text.chars().filter(|&c| is_stripped(c)).count();
    if removed == 0 {
        return (Cow::Borrowed(text), 0);
    }
    (
        Cow::Owned(text.chars().filter(|&c| !is_stripped(c)).collect()),
        removed,
    )
}

/// The characters of `text` that [`strip_invisible`] would remove, each
/// once, in code point order: what a person reviewing a file is told it
/// holds.
#[must_use]
pub fn invisible_in(text: &str) -> Vec<char> {
    let found: std::collections::BTreeSet<char> =
        text.chars().filter(|&c| is_stripped(c)).collect();
    found.into_iter().collect()
}

/// How many code points [`code_points`] names before it counts the rest.
///
/// **Provisional.** A line's worth: a file holding a run of tag characters
/// spells a sentence with them, and the person needs to know that there are
/// some, and which kind, not each.
pub const NAMED_CODE_POINTS: usize = 8;

/// `characters` named as a person reads them: `U+202E, U+E0041` and, past
/// [`NAMED_CODE_POINTS`], how many more.
#[must_use]
pub fn code_points(characters: &[char]) -> String {
    let mut named: Vec<String> = characters
        .iter()
        .take(NAMED_CODE_POINTS)
        .map(|&c| code_point(c))
        .collect();
    if characters.len() > NAMED_CODE_POINTS {
        named.push(format!("{} more", characters.len() - NAMED_CODE_POINTS));
    }
    named.join(", ")
}

/// One character's code point, `U+` and at least four upper-case hexadecimal
/// digits, as Unicode writes it.
#[must_use]
pub fn code_point(c: char) -> String {
    format!("U+{:04X}", u32::from(c))
}

/// `path` shortened to at most `max_chars` characters for a message, from
/// its middle: its first directory and as many of its last components as
/// fit are kept whole, with `…` where it cut (`/home/…/policies/bad.toml`). The
/// last component, the file's name, is always kept whole, so a name longer than
/// the bound leaves the result longer than it: a name is at most 255 bytes on
/// the filesystems the host runs on, which no terminal is filled by, and a
/// message that lost it would say nothing a person could act on.
///
/// `path` is shortened as given: a caller that shows it reveals it first.
#[must_use]
pub fn shorten_path(path: &str, max_chars: usize) -> String {
    let length = |text: &str| text.chars().count();
    if length(path) <= max_chars {
        return path.to_owned();
    }
    let components: Vec<&str> = path.split('/').collect();
    let last = components.len() - 1;
    // The tail starts at component `tail` and is `/` and the rest; the head
    // ends before component `head` and is the components before it and `/`.
    let tail_text = |tail: usize| format!("/{}", components[tail..].join("/"));
    let head_text = |head: usize| format!("{}/", components[..head].join("/"));
    let ellipsis = 1;
    let mut tail = last;
    if last == 0 || length(&tail_text(tail)) + ellipsis > max_chars {
        // No directory, or the name alone fills the bound: the name whole.
        return if last == 0 {
            path.to_owned()
        } else {
            format!("…{}", tail_text(tail))
        };
    }
    // The first directory, `/home/` of an absolute path, `project/` of a
    // relative one, when it fits beside the name.
    let first = if components[0].is_empty() { 2 } else { 1 };
    let mut head = if first < tail
        && length(&head_text(first)) + ellipsis + length(&tail_text(tail)) <= max_chars
    {
        first
    } else {
        0
    };
    let fits = |head: usize, tail: usize| {
        let head = if head == 0 {
            0
        } else {
            length(&head_text(head))
        };
        head + ellipsis + length(&tail_text(tail)) <= max_chars
    };
    // Components from the end first, since they say where the file is, then
    // from the start.
    while tail > head.max(1) && fits(head, tail - 1) {
        tail -= 1;
    }
    while head > 0 && head + 1 < tail && fits(head + 1, tail) {
        head += 1;
    }
    if head == 0 {
        format!("…{}", tail_text(tail))
    } else {
        format!("{}…{}", head_text(head), tail_text(tail))
    }
}

/// Code points as the host names them (`U+202E`), named as a person reads
/// them: at most [`NAMED_CODE_POINTS`], then how many more.
#[must_use]
pub fn named_code_points(points: &[String]) -> String {
    let mut named: Vec<String> = points.iter().take(NAMED_CODE_POINTS).cloned().collect();
    if points.len() > NAMED_CODE_POINTS {
        named.push(format!("{} more", points.len() - NAMED_CODE_POINTS));
    }
    named.join(", ")
}

/// The most line pairs [`line_diff`] compares; past it the whole of each
/// side is shown removed and added. **Provisional**: an instruction file is
/// shown whole up to 32 KiB, and a comparison of every line with every other
/// costs their product, so a bound keeps a file of many short lines from making
/// a review slow; four million pairs is two thousand lines a side, far more
/// than an instruction file holds.
pub const MAX_DIFF_PAIRS: usize = 4_000_000;

/// One line of a difference: kept, removed or added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineChange<'a> {
    /// In both.
    Kept(&'a str),
    /// Only in the earlier version.
    Removed(&'a str),
    /// Only in the later version.
    Added(&'a str),
}

/// The lines that differ between `before` and `after`, a longest common
/// subsequence of their lines kept, in order: the difference every client
/// shows a person before they accept an instruction file. Past
/// [`MAX_DIFF_PAIRS`], every line of `before` removed and every line of `after`
/// added: whole, never a difference that hides a line.
#[must_use]
pub fn line_diff<'a>(before: &'a str, after: &'a str) -> Vec<LineChange<'a>> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    if old.len().saturating_mul(new.len()) > MAX_DIFF_PAIRS {
        return old
            .iter()
            .map(|l| LineChange::Removed(l))
            .chain(new.iter().map(|l| LineChange::Added(l)))
            .collect();
    }
    // lengths[i][j]: the length of a longest common subsequence of old[i..]
    // and new[j..].
    let width = new.len() + 1;
    let mut lengths = vec![0u32; (old.len() + 1) * width];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            lengths[i * width + j] = if old[i] == new[j] {
                lengths[(i + 1) * width + j + 1] + 1
            } else {
                lengths[(i + 1) * width + j].max(lengths[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < old.len() && j < new.len() {
        if old[i] == new[j] {
            out.push(LineChange::Kept(old[i]));
            i += 1;
            j += 1;
        } else if lengths[(i + 1) * width + j] >= lengths[i * width + j + 1] {
            out.push(LineChange::Removed(old[i]));
            i += 1;
        } else {
            out.push(LineChange::Added(new[j]));
            j += 1;
        }
    }
    out.extend(old[i..].iter().map(|l| LineChange::Removed(l)));
    out.extend(new[j..].iter().map(|l| LineChange::Added(l)));
    out
}

/// The difference between `before` and `after` as a person reads it, each
/// side revealed first ([`reveal_keeping_lines`]): one line per line
/// removed, `- ` and the line, or added, `+ `, in order, or one saying no
/// line differs. A client puts each behind its own gutter.
#[must_use]
pub fn difference_lines(before: &str, after: &str) -> Vec<String> {
    let before = reveal_keeping_lines(before);
    let after = reveal_keeping_lines(after);
    let changes = line_diff(&before, &after);
    if changes.iter().all(|c| matches!(c, LineChange::Kept(_))) {
        return vec!["(no line differs)".to_owned()];
    }
    changes
        .into_iter()
        .filter_map(|change| match change {
            LineChange::Kept(_) => None,
            LineChange::Removed(line) => Some(format!("- {line}")),
            LineChange::Added(line) => Some(format!("+ {line}")),
        })
        .collect()
}

/// The characters that read as a backtick: the backtick itself and its
/// look-alikes, each of which words shown between backticks could use to
/// seem to close their quote.
pub const BACKTICKS: &[char] = &['`', '\u{FF40}', '\u{02CB}', '\u{1FEF}', '\u{2035}'];

/// `text` as it may be shown between backticks beside the host's own
/// words: on one line and hiding nothing ([`reveal`]), and every character
/// that reads as a backtick ([`BACKTICKS`]) written as an apostrophe, so
/// nothing in it can seem to close the quote and speak as the host (a
/// verifier's words beside what the host found of them).
#[must_use]
pub fn quotable(text: &str) -> String {
    reveal(text).replace(BACKTICKS, "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    // A name is read in the letters it is written in, and a quote in it does
    // not end it.
    #[test]
    fn what_is_quoted_keeps_its_letters() {
        assert_eq!(quoted("खोजें ที่"), "\"खोजें ที่\"");
        assert_eq!(quoted("say \"no\""), "\"say \\\"no\\\"\"");
        assert_eq!(quoted("a\u{202E}b"), "\"a\\u{202E}b\"");
    }

    /// Words a shell could read as other than they are: quotes, a
    /// backslash before a quote, which `fish` reads as an escape inside
    /// single quotes where the others do not, substitutions, globs,
    /// braces, `zsh`'s `=` expansion, and a separator.
    const HOSTILE_WORDS: &[&str] = &[
        "\\'; echo INJECTED; #",
        "it's",
        "a\\b",
        "a\\\\b",
        "a\\",
        "\\",
        "'",
        "''",
        "x'\\''y",
        "\\'\\'",
        "a b\\'c",
        "$(echo INJECTED)",
        "`echo INJECTED`",
        ";echo INJECTED",
        "my notes.txt",
        "=ls",
        "{a,b}",
        "~/x",
        "*",
        "$HOME",
        "%self",
        "#c",
        " ",
        "",
        "src/lib.rs",
    ];

    // A word holding `\'` quoted the POSIX way, `'…'\''…'`, closes `fish`'s
    // quote early, and what follows runs. Each word is printed by `sh`,
    // `bash`, `zsh` and `fish` exactly as it is, and nothing it holds runs.
    // Each shell must be installed, as CI's test host installs them: the test
    // fails rather than skips without one, since the shell left out could be
    // the one that differs.
    #[test]
    fn every_shell_reads_a_quoted_word_as_the_word_and_runs_nothing_of_it() {
        for shell in ["sh", "bash", "zsh", "fish"] {
            for word in HOSTILE_WORDS {
                let line = format!("printf '[%s]' {}", shell_word(word));
                let ran = std::process::Command::new(shell)
                    .arg("-c")
                    .arg(&line)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", "/nonexistent")
                    .output()
                    .unwrap_or_else(|e| panic!("{shell} is installed: {e}"));
                let printed = String::from_utf8_lossy(&ran.stdout);
                assert_eq!(printed, format!("[{word}]"), "{shell} reading {line}");
                assert!(!printed.contains("INJECTED") || word.contains("INJECTED"));
            }
        }
    }

    // What makes it so: no backslash and no quote is ever inside the
    // quotes, and a word needing none is printed as it is.
    #[test]
    fn a_quoted_word_holds_no_backslash_or_quote_inside_its_quotes() {
        assert_eq!(shell_word("src/lib.rs"), "src/lib.rs");
        assert_eq!(shell_word("it's"), "'it'\\''s'");
        assert_eq!(shell_word("a\\'b"), "'a'\\\\\\''b'");
        assert_eq!(shell_word("=ls"), "'=ls'");
        assert_eq!(shell_word(""), "''");
        for word in HOSTILE_WORDS {
            let quoted = shell_word(word);
            let mut inside = false;
            let mut escaped = false;
            for c in quoted.chars() {
                if inside {
                    assert!(c != '\\', "a backslash inside the quotes of {quoted}");
                    if c == '\'' {
                        inside = false;
                    }
                } else if escaped {
                    assert!(matches!(c, '\'' | '\\'), "{quoted}");
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '\'' {
                    inside = true;
                }
            }
            assert!(!inside && !escaped, "{quoted} ends inside a quote");
        }
    }

    /// The set, written out apart from the table, so a range left out of the
    /// table is a range this test still asks about.
    const LISTED_RANGES: [(u32, u32); 9] = [
        (0x00AD, 0x00AD),
        (0x180E, 0x180E),
        (0x200B, 0x200B),
        (0x202A, 0x202E),
        (0x2060, 0x2064),
        (0x2066, 0x2069),
        (0xFEFF, 0xFEFF),
        (0xE0000, 0xE007F),
        (0xE0100, 0xE01EF),
    ];

    // Each range of the set is revealed as its escape and stripped, at its
    // first and last code point and every `Cc`.
    #[test]
    fn each_range_of_the_set_is_revealed_and_stripped() {
        assert_eq!(INVISIBLE, LISTED_RANGES);
        for (first, last) in LISTED_RANGES {
            for code in [first, last, first + (last - first) / 2] {
                let c = char::from_u32(code).unwrap();
                let text = format!("a{c}b");
                assert_eq!(
                    reveal(&text),
                    format!("a\\u{{{code:X}}}b"),
                    "U+{code:04X} revealed"
                );
                assert_eq!(
                    strip_invisible(&text),
                    (Cow::Borrowed("ab"), 1),
                    "U+{code:04X}"
                );
                assert!(is_invisible(c), "U+{code:04X}");
            }
            // Just outside each range, nothing is hidden.
            for code in [first - 1, last + 1] {
                let Some(c) = char::from_u32(code) else {
                    continue;
                };
                if LISTED_RANGES.iter().any(|&(f, l)| (f..=l).contains(&code)) || c.is_control() {
                    continue;
                }
                assert!(!is_invisible(c), "U+{code:04X} is outside the set");
            }
        }
        for code in (0..=0x1F).chain(0x7F..=0x9F) {
            let c = char::from_u32(code).unwrap();
            assert!(is_revealed(c), "U+{code:04X}");
            assert!(!reveal(&c.to_string()).contains(c), "U+{code:04X}");
        }
        assert_eq!(reveal("a\u{1B}[2Jb"), "a\\u{1B}[2Jb");
        assert_eq!(reveal("one\ntwo\tthree\r"), "one\\ntwo\\tthree\\r");
        assert_eq!(reveal("\u{85}"), "\\u{85}");
        assert_eq!(strip_invisible("a\u{1B}[2Jb").0, "a[2Jb");
    }

    // Judgment: the joiners, the marks and the basic variation selectors are
    // kept by both, and nothing else visible is touched; strip keeps `Cc`'s tab
    // and line breaks.
    #[test]
    fn the_joiners_marks_and_basic_variation_selectors_are_kept() {
        let kept = "\u{200C}\u{200D}\u{200E}\u{200F}\u{FE00}\u{FE0F}\u{2764}\u{FE0F} \
                    \u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645} \
                    \u{0915}\u{094D}\u{200D}\u{0937} naïve 日本";
        assert!(matches!(reveal(kept), Cow::Borrowed(_)));
        assert!(matches!(strip_invisible(kept), (Cow::Borrowed(_), 0)));
        let lines = "one\ttwo\nthree\r\nfour\u{0B}five\u{0C}six\u{85}seven";
        assert_eq!(strip_invisible(lines), (Cow::Borrowed(lines), 0));
        assert!(invisible_in(lines).is_empty());
        assert_eq!(
            reveal_keeping_lines("a\tb\nc\rd\u{202E}"),
            "a\tb\nc\\rd\\u{202E}"
        );
        assert_eq!(reveal_keeping_lines("over\rwrite"), "over\\rwrite");
    }

    // A reviewed text's hidden characters are named, each once, in order, the
    // rest counted past the bound.
    #[test]
    fn a_texts_hidden_characters_are_named_once_each() {
        let text = "fine\u{E0041}\u{202E}\u{E0041}\u{200B}\n";
        assert_eq!(invisible_in(text), ['\u{200B}', '\u{202E}', '\u{E0041}']);
        assert_eq!(code_points(&invisible_in(text)), "U+200B, U+202E, U+E0041");
        let tags: String = (0xE0041..0xE0041 + 12)
            .map(|c| char::from_u32(c).unwrap())
            .collect();
        let named = code_points(&invisible_in(&tags));
        assert!(named.ends_with(", 4 more"), "{named}");
        assert_eq!(code_point('\u{AD}'), "U+00AD");
    }

    // A path is shortened from its middle, its last component whole,
    // within the bound.
    #[test]
    fn a_shortened_path_keeps_its_file_name_whole() {
        let path = "/home/pat/git/project/.oath/policies/bad.toml";
        assert_eq!(shorten_path(path, 25), "/home/…/policies/bad.toml");
        assert_eq!(shorten_path(path, 200), path);
        for bound in 12..path.chars().count() {
            let short = shorten_path(path, bound);
            assert!(short.ends_with("/bad.toml"), "{bound}: {short}");
            assert!(short.chars().count() <= bound, "{bound}: {short}");
            assert!(short.contains('…'), "{bound}: {short}");
        }
        // A name longer than the bound is kept whole.
        let long = format!("/srv/{}.toml", "n".repeat(120));
        let short = shorten_path(&long, 40);
        assert_eq!(short, format!("…/{}.toml", "n".repeat(120)));
        // A relative path keeps its first directory where it fits.
        assert_eq!(
            shorten_path("project/a/b/c/d/e/f/g/policies/bad.toml", 30),
            "project/…/g/policies/bad.toml"
        );
        // A name with no directory is the name.
        assert_eq!(shorten_path(&"x".repeat(90), 10), "x".repeat(90));
    }

    // The difference keeps what both share and names each line removed and
    // added, in order.
    #[test]
    fn a_difference_names_each_line_removed_and_added_in_order() {
        let before = "# Rules\nbe brief\nrun the tests\n";
        let after = "# Rules\nrun the tests\nnever push\n";
        assert_eq!(
            line_diff(before, after),
            [
                LineChange::Kept("# Rules"),
                LineChange::Removed("be brief"),
                LineChange::Kept("run the tests"),
                LineChange::Added("never push"),
            ]
        );
        assert!(
            line_diff("same\n", "same\n")
                .iter()
                .all(|c| matches!(c, LineChange::Kept(_)))
        );
        assert_eq!(
            difference_lines(before, after),
            ["- be brief", "+ never push"]
        );
        assert_eq!(difference_lines("same\n", "same\n"), ["(no line differs)"]);
        // Each side revealed: a line holding a hidden character reads as
        // changed, its escape shown.
        assert_eq!(
            difference_lines("a\n", "a\u{E0041}\n"),
            ["- a", "+ a\\u{E0041}"]
        );
    }

    // Provisional: past its bound the difference is whole, every line removed
    // and added, never one that hides a line.
    #[test]
    fn a_difference_past_its_bound_is_shown_whole() {
        // Two thousand and one lines a side, one of them changed: within
        // the bound only the one would differ.
        let before: String = (0..2_001).map(|n| format!("line {n}\n")).collect();
        let after = before.replace("line 7\n", "line seven\n");
        let changes = line_diff(&before, &after);
        assert_eq!(changes.len(), 4_002);
        assert!(changes.iter().all(|c| !matches!(c, LineChange::Kept(_))));
        assert!(matches!(changes[0], LineChange::Removed("line 0")));
        assert!(matches!(changes[2_001], LineChange::Added("line 0")));
        let near: String = (0..100).map(|n| format!("line {n}\n")).collect();
        let edited = near.replace("line 7\n", "line seven\n");
        let changed = line_diff(&near, &edited);
        assert_eq!(
            changed
                .iter()
                .filter(|c| !matches!(c, LineChange::Kept(_)))
                .count(),
            2
        );
    }

    // Code points the host names are named at most eight, then counted.
    #[test]
    fn named_code_points_are_bounded_and_counted() {
        let points: Vec<String> = (0..10).map(|n| format!("U+E00{n:02X}")).collect();
        let named = named_code_points(&points);
        assert!(named.starts_with("U+E0000, U+E0001"), "{named}");
        assert!(named.ends_with("U+E0007, 2 more"), "{named}");
        assert!(!named.contains("U+E0008"), "{named}");
        assert_eq!(named_code_points(&points[..1]), "U+E0000");
    }

    // Words quoted beside the host's are on one line, hide nothing, and hold no
    // backtick or look-alike that could seem to close their quote.
    #[test]
    fn quotable_words_cannot_close_their_quote_or_hide_a_line() {
        let shown = quotable("a`b\u{FF40}c\u{02CB}d\u{1FEF}e\u{2035}f\nexit 0\u{202e}");
        assert_eq!(shown, "a'b'c'd'e'f\\nexit 0\\u{202E}");
        assert!(!shown.contains('\n'));
        assert_eq!(quotable("cargo test"), "cargo test");
    }
}
