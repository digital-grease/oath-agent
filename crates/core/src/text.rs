//! Characters a person cannot see, and paths shortened for display.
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
//! **Judgment**: the zero-width joiners (U+200C, U+200D), the left-to-right and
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
/// **Judgment:** "`Cc`'s line breaks and tabs"; these are the `Cc` characters
/// Unicode's line breaking classes as mandatory breaks (`BK`, `CR`, `LF`, `NL`)
/// and the tab. A form feed is still a page break in old source files, and none
/// of them reorders or hides text.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Set, written out apart from the table, so a range left out of the table
    /// is a range this test still asks about.
    const MEMO_RANGES: [(u32, u32); 9] = [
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
        assert_eq!(INVISIBLE, MEMO_RANGES);
        for (first, last) in MEMO_RANGES {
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
                if MEMO_RANGES.iter().any(|&(f, l)| (f..=l).contains(&code)) || c.is_control() {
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

    // Item 3: a path is shortened from its middle, its last component whole,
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
}
