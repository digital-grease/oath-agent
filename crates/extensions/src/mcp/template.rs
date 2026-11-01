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

/// The parts of `template`, or `None` for one this does not read: an
/// unclosed or empty expression, or one with an operator, a modifier or
/// more than one variable.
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

/// Whether `value` is one simple string expansion could give and stays one
/// value: unreserved characters and percent-encodings, at least one, whose
/// decoding holds no `/` or `\` and is not `.` or `..`.
fn one_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let hex = |c: u8| (c as char).to_digit(16);
            let (Some(high), Some(low)) = (
                bytes.get(i + 1).copied().and_then(hex),
                bytes.get(i + 2).copied().and_then(hex),
            ) else {
                return false;
            };
            decoded.push(u8::try_from(high * 16 + low).unwrap_or(0));
            i += 3;
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            decoded.push(b);
            i += 1;
        } else {
            return false;
        }
    }
    !decoded.is_empty()
        && !decoded.contains(&b'/')
        && !decoded.contains(&b'\\')
        && decoded != b"."
        && decoded != b".."
}

/// Whether `uri` is one `template` names, as this module reads a template.
#[must_use]
pub fn names(template: &str, uri: &str) -> bool {
    let Some(parts) = parts(template) else {
        return false;
    };
    matches_from(&parts, uri)
}

fn matches_from(parts: &[Part<'_>], uri: &str) -> bool {
    match parts.split_first() {
        None => uri.is_empty(),
        Some((Part::Literal(text), rest)) => uri
            .strip_prefix(text)
            .is_some_and(|after| matches_from(rest, after)),
        Some((Part::Value, rest)) => match rest.first() {
            // The last part: the value is all that is left.
            None => one_value(uri),
            // The value runs to the next literal's first place that lets the
            // rest match: a value holds no reserved character, so a literal
            // that begins with one is found where the value ends.
            Some(Part::Literal(next)) => uri
                .match_indices(next)
                .map(|(at, _)| at)
                .any(|at| one_value(&uri[..at]) && matches_from(rest, &uri[at..])),
            Some(Part::Value) => false,
        },
    }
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
}
