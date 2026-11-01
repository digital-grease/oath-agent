//! Whether a URI is one a listed resource template names
//! (RFC 6570, copied).
//!
//! A resource is read only when its server listed it, a listed template
//! names it, or a link from the same server reached the task, so an agent
//! cannot have a server fetch what it never offered. This decides the
//! second.
//!
//! **Provisional**: RFC 6570's simplest form, Level 1, alone. A template is
//! literal text and expressions `{name}`, each a variable with no operator and
//! no modifier; it names a URI when the literal text is the URI's own, in
//! order, and each expression stands for a value simple string expansion could
//! give: one or more unreserved characters (`ALPHA`, `DIGIT`, `-`, `.`, `_`,
//! `~`) or percent-encodings. A template with any other expression, an operator
//! (`+`, `#`, `.`, `/`, `;`, `?`, `&`) or a modifier (`:n`, `*`) among them,
//! names no URI here: it fails closed, and what it lists is read by a listed
//! URI or a link.
//!
//! A value must also stay one value: its percent-decoding holds no `/` or
//! `\`, and it is not `.` or `..`, so a template such as `file:///notes/{name}`
//! cannot be made to name a path outside the place it describes, whatever
//! a server does with what it is sent (a **judgment** beyond RFC 6570,
//! which allows them).

/// One part of a template.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part<'t> {
    /// Text the URI holds as it is.
    Literal(&'t str),
    /// An expression of simple string expansion.
    Value,
}

/// The most expressions a template that names a URI holds.
///
/// **Provisional** (beyond): a match takes a pass over the URI for each part of
/// its template, and a template is a server's, so the number of its parts is
/// bounded, failing closed: a template with more names no URI here, and what it
/// lists is read by a listed URI or a link. Sixteen, since a resource template
/// names a handful of things (a project, an issue, a file) and one of sixteen
/// is already past what any server this host was built against lists.
const MAX_TEMPLATE_VALUES: usize = 16;

/// The parts of `template`, or `None` for one this does not read: an
/// unclosed or empty expression, one with an operator, a modifier or
/// more than one variable, or more than [`MAX_TEMPLATE_VALUES`] of them.
fn parts(template: &str) -> Option<Vec<Part<'_>>> {
    let mut parts = Vec::new();
    let mut rest = template;
    while !rest.is_empty() {
        match rest.find('{') {
            Some(0) => {
                let close = rest.find('}')?;
                let name = &rest[1..close];
                let plain = !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
                if !plain || name.starts_with('.') {
                    return None;
                }
                // Two expressions with nothing between them could split one
                // value any way, so a template that has them names no URI.
                if parts.last() == Some(&Part::Value) {
                    return None;
                }
                parts.push(Part::Value);
                if parts.iter().filter(|p| **p == Part::Value).count() > MAX_TEMPLATE_VALUES {
                    return None;
                }
                rest = &rest[close + 1..];
            }
            Some(open) => {
                parts.push(Part::Literal(&rest[..open]));
                rest = &rest[open..];
            }
            None => {
                if rest.contains('}') {
                    return None;
                }
                parts.push(Part::Literal(rest));
                rest = "";
            }
        }
    }
    if parts
        .iter()
        .any(|part| matches!(part, Part::Literal(text) if text.contains('}')))
    {
        return None;
    }
    Some(parts)
}

/// The token of a value that begins at one byte of a URI.
#[derive(Debug, Clone, Copy, Default)]
struct Token {
    /// Its length: 1 for an unreserved character (`ALPHA`, `DIGIT`, `-`,
    /// `.`, `_`, `~`), 3 for a percent-encoding, 0 where no value's token
    /// begins.
    len: usize,
    /// Whether it decodes to `.`.
    dot: bool,
    /// Whether it decodes to `/` or `\`, which no value holds.
    splits: bool,
}

/// The token beginning at each byte of `uri`.
fn tokens(uri: &[u8]) -> Vec<Token> {
    let hex = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16));
    (0..uri.len())
        .map(|at| match uri[at] {
            b'%' => match (hex(uri.get(at + 1)), hex(uri.get(at + 2))) {
                (Some(high), Some(low)) => {
                    let decoded = high * 16 + low;
                    Token {
                        len: 3,
                        dot: decoded == u32::from(b'.'),
                        splits: decoded == u32::from(b'/') || decoded == u32::from(b'\\'),
                    }
                }
                _ => Token::default(),
            },
            b if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') => Token {
                len: 1,
                dot: b == b'.',
                splits: false,
            },
            _ => Token::default(),
        })
        .collect()
}

/// Each byte of `uri` that `literal` begins at, places that overlap
/// among them, found in one pass (Knuth, Morris and Pratt): the work is
/// the URI's length and the literal's, not their product.
fn places(literal: &[u8], uri: &[u8]) -> Vec<bool> {
    let mut found = vec![false; uri.len() + 1];
    if literal.is_empty() {
        found.fill(true);
        return found;
    }
    // For each prefix of the literal, the longest proper prefix of it that
    // is also its suffix.
    let mut border = vec![0; literal.len()];
    let mut held = 0;
    for at in 1..literal.len() {
        while held > 0 && literal[at] != literal[held] {
            held = border[held - 1];
        }
        if literal[at] == literal[held] {
            held += 1;
        }
        border[at] = held;
    }
    let mut held = 0;
    for (at, byte) in uri.iter().enumerate() {
        while held > 0 && *byte != literal[held] {
            held = border[held - 1];
        }
        if *byte == literal[held] {
            held += 1;
        }
        if held == literal.len() {
            found[at + 1 - held] = true;
            held = border[held - 1];
        }
    }
    found
}

/// Whether `uri` is one `template` names, as this module reads a template.
#[must_use]
pub fn names(template: &str, uri: &str) -> bool {
    let Some(parts) = parts(template) else {
        return false;
    };
    matches(&parts, uri.as_bytes())
}

// What a value's tokens so far are, at a byte a value could reach.
/// A value may begin here.
const START: u8 = 1;
/// One token, decoding to `.`, so far.
const ONE_DOT: u8 = 2;
/// Two tokens, each decoding to `.`, so far.
const TWO_DOTS: u8 = 4;
/// A whole value: one or more tokens, none `/` or `\`, not `.` or `..`.
const WHOLE: u8 = 8;

/// Whether `parts`, in order, cover the whole of `uri`.
///
/// One pass forward over the parts, carrying the set of bytes each could
/// end at (the backtracking search this replaces tried every split of a URI
/// among a template's values, and a template of a few values joined by one
/// literal took hours over a URI of 2 KiB that did not match). A literal moves
/// each byte it is found at past itself; a value moves each byte it may begin
/// at along its tokens, one at a time, to every byte that ends a whole value.
/// Tokens begin where the one before ends, so a value's tokens from two
/// beginnings that reach one byte go on alike, and what each byte holds is a
/// few flags. A literal's places are found in one pass too ([`places`]), so the
/// work is at most the parts, no more than [`MAX_TEMPLATE_VALUES`] values and a
/// literal after each, times the URI's bytes, with the template's own length.
fn matches(parts: &[Part<'_>], uri: &[u8]) -> bool {
    let tokens = tokens(uri);
    let mut reach = vec![false; uri.len() + 1];
    reach[0] = true;
    let mut flags = vec![0u8; uri.len() + 1];
    for part in parts {
        let mut next = vec![false; uri.len() + 1];
        match part {
            Part::Literal(text) => {
                let found = places(text.as_bytes(), uri);
                for (at, reached) in reach.iter().enumerate() {
                    if *reached && found[at] {
                        next[at + text.len()] = true;
                    }
                }
            }
            Part::Value => {
                for (flag, reached) in flags.iter_mut().zip(&reach) {
                    *flag = if *reached { START } else { 0 };
                }
                for at in 0..uri.len() {
                    let (held, token) = (flags[at], tokens[at]);
                    if held == 0 || token.len == 0 || token.splits {
                        continue;
                    }
                    let mut after = 0;
                    if held & START != 0 {
                        after |= if token.dot { ONE_DOT } else { WHOLE };
                    }
                    if held & ONE_DOT != 0 {
                        after |= if token.dot { TWO_DOTS } else { WHOLE };
                    }
                    if held & (TWO_DOTS | WHOLE) != 0 {
                        after |= WHOLE;
                    }
                    flags[at + token.len] |= after;
                }
                for (reached, flag) in next.iter_mut().zip(&flags) {
                    *reached = flag & WHOLE != 0;
                }
            }
        }
        if !next.contains(&true) {
            return false;
        }
        reach = next;
    }
    reach[uri.len()]
}

#[cfg(test)]
mod tests {
    use super::names;

    // A Level 1 template names the URIs simple string expansion gives, literal
    // text in place and each value one or more unreserved characters or
    // percent-encodings.
    #[test]
    fn a_level_one_template_names_what_simple_expansion_gives() {
        assert!(names("tracker://issues/{id}", "tracker://issues/42"));
        assert!(names(
            "tracker://{project}/issues/{id}",
            "tracker://oath/issues/42"
        ));
        assert!(names("notes://{name}.md", "notes://release%20plan.md"));
        assert!(names("plain://fixed", "plain://fixed"));
        assert!(!names("tracker://issues/{id}", "tracker://issues/"));
        assert!(!names("tracker://issues/{id}", "tracker://pulls/42"));
        assert!(!names("tracker://issues/{id}", "tracker://issues/42?all"));
        assert!(!names("tracker://issues/{id}", "tracker://issues/a b"));
    }

    // The judgment: a value stays one value, so a template cannot be made to
    // name a path outside the place it describes.
    #[test]
    fn a_value_never_reaches_past_its_place() {
        let notes = "file:///notes/{name}";
        assert!(names(notes, "file:///notes/plan"));
        for escape in [
            "file:///notes/../etc/passwd",
            "file:///notes/..",
            "file:///notes/.",
            "file:///notes/..%2Fetc%2Fpasswd",
            "file:///notes/%2e%2e",
            "file:///notes/a%5Cb",
            "file:///notes/a%2",
        ] {
            assert!(!names(notes, escape), "{escape}");
        }
    }

    // Provisional: any template past Level 1 names no URI, failing closed.
    #[test]
    fn a_template_past_level_one_names_nothing() {
        for template in [
            "file:///{+path}",
            "file:///{/path}",
            "file:///{path*}",
            "file:///{path:3}",
            "file:///{a,b}",
            "file:///{a}{b}",
            "file:///{}",
            "file:///{a",
            "file:///a}",
        ] {
            assert!(!names(template, "file:///abc"), "{template}");
        }
    }

    // A value of dots other than `.` and `..` is one value, and a literal is
    // found wherever it falls, two places of it overlapping or not.
    #[test]
    fn a_value_ends_wherever_the_literal_after_it_lets_the_rest_match() {
        let notes = "file:///notes/{name}";
        for name in ["...", ".a", "a..", "%2e%2e%2e", "%41"] {
            assert!(names(notes, &format!("file:///notes/{name}")), "{name}");
        }
        assert!(names("x://{v}aa", "x://baaa"));
        assert!(names("x://{a}-{b}/end", "x://a-b-c/end"));
        assert!(names("x://{a}.{b}", "x://x..y"));
        assert!(!names("x://{a}-{b}/end", "x://a-b-c/end/"));
        assert!(!names("x://{a}-{b}/end", "x://-/end"));
    }

    // Provisional: a template of more values than the bound names no URI,
    // failing closed, and one at the bound does.
    #[test]
    fn a_template_of_more_values_than_the_bound_names_nothing() {
        let template = |n: usize| {
            let values: Vec<String> = (0..n).map(|i| format!("{{v{i}}}")).collect();
            format!("x://{}", values.join("/"))
        };
        let uri = |n: usize| format!("x://{}", vec!["a"; n].join("/"));
        assert!(names(&template(16), &uri(16)));
        assert!(!names(&template(17), &uri(17)));
    }

    // Overlapping places of a literal are each found, in one pass.
    #[test]
    fn a_literal_is_found_at_every_place_it_begins() {
        let found = |literal: &str, uri: &str| -> Vec<usize> {
            super::places(literal.as_bytes(), uri.as_bytes())
                .iter()
                .enumerate()
                .filter_map(|(at, found)| found.then_some(at))
                .collect()
        };
        assert_eq!(found("aa", "aaaa"), [0, 1, 2]);
        assert_eq!(found("aba", "ababa"), [0, 2]);
        assert_eq!(found("abc", "ababc"), [2]);
        assert_eq!(found("x", "abc"), Vec::<usize>::new());
    }

    // A template is a server's, and a URI is the model's, so neither may make a
    // match take longer than one pass over the URI per part. Many values joined
    // by one literal, against a URI of 2 KiB (`MAX_RESOURCE_URI_BYTES`) of that
    // literal's places with no match, tried every split before, and took hours;
    // the match runs on a thread, so a failure is a timeout, not a hung test.
    #[test]
    fn a_hostile_template_and_uri_are_matched_in_one_pass_not_by_trying_every_split() {
        let values: Vec<String> = (0..16).map(|i| format!("{{v{i}}}")).collect();
        let cases = [
            (
                format!("x://{}/end", values[..6].join("-")),
                format!("x://{}", "a-".repeat(1_022)),
            ),
            (
                format!("x://{}/end", values.join("-")),
                format!("x://{}a", "a-".repeat(1_021)),
            ),
            (
                format!("x://{{a}}{}{{b}}/end", "-a".repeat(500)),
                format!("x://{}", "a-".repeat(1_022)),
            ),
            (
                format!("x://{}.md", values[..8].join(".")),
                format!("x://{}", "a.".repeat(1_022)),
            ),
        ];
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let named: Vec<bool> = cases
                .iter()
                .map(|(template, uri)| {
                    assert!(uri.len() <= 2_048);
                    names(template, uri)
                })
                .collect();
            done.send(named).unwrap();
        });
        let named = finished
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("four matches over 2 KiB finish in well under ten seconds");
        assert_eq!(named, [false; 4]);
    }
}
