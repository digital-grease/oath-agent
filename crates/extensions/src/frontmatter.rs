//! A `SKILL.md`'s front matter, read as the small part of YAML the Agent
//! Skills format uses.
//!
//! # Why not a YAML library
//!
//! A skill's front matter is a repository's text, read before any person has
//! looked at it. Full YAML is a large language for that: anchors and aliases
//! expand a short document into a huge one, tags name types, and flow
//! collections and multi-document streams each add a parser's worth of
//! surface. The format needs none of it: a mapping of names to strings, one
//! nested mapping of strings, and an occasional list. So this reads exactly
//! that and refuses everything else, which a skill author sees as a skill not
//! catalogued, with the reason. Refusing is the safe direction: a construct
//! read wrongly could give a skill a name or a version it does not have.
//!
//! What it reads:
//!
//! ```text
//! key: plain scalar            # a comment
//! key: 'single quoted'         # '' is a quote
//! key: "double quoted"         # \" \\ \n \t \/ \uXXXX
//! key: |                       # literal block; > folds; - and + chomp
//!   lines indented under it
//! key:                         # a mapping of scalars, indented by spaces
//!   inner/key: scalar
//! key:                         # or a list of scalars
//!   - item
//! ```

use std::collections::BTreeMap;

/// The largest front matter read.
///
/// **Provisional.** A name, a description of at most 1,024 characters and a
/// few metadata entries fit in a few KiB; 16 KiB leaves room and stops a
/// repository from making the parser walk a large document.
pub const MAX_FRONT_MATTER_BYTES: usize = 16 * 1024;

/// A front-matter value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A string.
    Scalar(String),
    /// A mapping of names to strings.
    Map(BTreeMap<String, String>),
    /// A list of strings.
    List(Vec<String>),
}

/// A `SKILL.md` split into its front matter and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The front matter's top-level keys and their values.
    pub fields: BTreeMap<String, Value>,
    /// Everything after the closing `---`.
    pub body: String,
}

/// Why front matter was refused, naming the line, never quoting it: the text
/// is a repository's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrontMatterError {
    /// The file does not begin with a `---` line, or never closes it.
    #[error("SKILL.md does not begin with front matter between `---` lines")]
    Missing,
    /// The front matter is larger than [`MAX_FRONT_MATTER_BYTES`].
    #[error("the front matter is larger than {MAX_FRONT_MATTER_BYTES} bytes")]
    TooLarge,
    /// A line this reader does not accept.
    #[error("front matter line {line}: {reason}")]
    Line {
        /// The line, counting the opening `---` as line 1.
        line: usize,
        /// What is wrong with it.
        reason: &'static str,
    },
}

fn at(line: usize, reason: &'static str) -> FrontMatterError {
    FrontMatterError::Line { line, reason }
}

/// Split `text` into its front matter and body, and read the front matter.
///
/// # Errors
///
/// Returns [`FrontMatterError`] for front matter that is missing, too large,
/// or holds anything outside the subset this module reads.
pub fn parse(text: &str) -> Result<Document, FrontMatterError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.split_inclusive('\n');
    let first = lines.next().ok_or(FrontMatterError::Missing)?;
    if trim_eol(first) != "---" {
        return Err(FrontMatterError::Missing);
    }
    let mut matter = Vec::new();
    let mut consumed = first.len();
    let mut closed = false;
    for line in lines.by_ref() {
        consumed += line.len();
        if trim_eol(line) == "---" {
            closed = true;
            break;
        }
        if consumed > MAX_FRONT_MATTER_BYTES {
            return Err(FrontMatterError::TooLarge);
        }
        matter.push(trim_eol(line));
    }
    if !closed {
        return Err(FrontMatterError::Missing);
    }
    let body = text[consumed..].to_owned();
    Ok(Document {
        fields: read_mapping(&matter)?,
        body,
    })
}

fn trim_eol(line: &str) -> &str {
    line.strip_suffix('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .unwrap_or(line)
}

/// The number of leading spaces; a tab in the indentation is refused.
fn indent(line: &str, number: usize) -> Result<usize, FrontMatterError> {
    let spaces = line.len() - line.trim_start_matches(' ').len();
    if line[spaces..].starts_with('\t') {
        return Err(at(number, "a tab in indentation"));
    }
    Ok(spaces)
}

fn blank_or_comment(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.is_empty() || trimmed.starts_with('#')
}

/// The top level: keys at column 0.
fn read_mapping(lines: &[&str]) -> Result<BTreeMap<String, Value>, FrontMatterError> {
    let mut fields = BTreeMap::new();
    let mut i = 0;
    while i < lines.len() {
        let number = i + 2;
        let line = lines[i];
        if blank_or_comment(line) {
            i += 1;
            continue;
        }
        if indent(line, number)? != 0 {
            return Err(at(number, "an indented line with no key above it"));
        }
        let (key, rest) = split_key(line, number)?;
        i += 1;
        let value = match rest {
            "" => {
                let (value, used) = read_nested(&lines[i..], i + 2)?;
                i += used;
                value
            }
            r if r.starts_with('|') || r.starts_with('>') => {
                let (text, used) = read_block(r, &lines[i..], i + 2, 0)?;
                i += used;
                Value::Scalar(text)
            }
            r => Value::Scalar(scalar(r, number)?),
        };
        if fields.insert(key.to_owned(), value).is_some() {
            return Err(at(number, "a key given twice"));
        }
    }
    Ok(fields)
}

/// `key: rest`, with the key's characters checked.
fn split_key(line: &str, number: usize) -> Result<(&str, &str), FrontMatterError> {
    let Some((key, rest)) = line.split_once(':') else {
        return Err(at(number, "a line that is not `key: value`"));
    };
    let key = key.trim_end();
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        return Err(at(
            number,
            "a key outside letters, digits, `-`, `_`, `.` and `/`",
        ));
    }
    if !(rest.is_empty() || rest.starts_with(' ')) {
        return Err(at(number, "a key not followed by `: `"));
    }
    Ok((key, rest.trim()))
}

/// The lines indented under a key with no value of its own: a mapping of
/// scalars or a list of scalars, or nothing.
fn read_nested(lines: &[&str], first: usize) -> Result<(Value, usize), FrontMatterError> {
    let mut used = 0;
    let mut map = BTreeMap::new();
    let mut list = Vec::new();
    let mut depth = None;
    while used < lines.len() {
        let number = first + used;
        let line = lines[used];
        if blank_or_comment(line) {
            used += 1;
            continue;
        }
        let spaces = indent(line, number)?;
        if spaces == 0 {
            break;
        }
        match depth {
            None => depth = Some(spaces),
            Some(d) if d != spaces => return Err(at(number, "an indentation that changes")),
            Some(_) => {}
        }
        let content = &line[spaces..];
        if let Some(item) =
            content
                .strip_prefix("- ")
                .or(if content == "-" { Some("") } else { None })
        {
            if !map.is_empty() {
                return Err(at(number, "a list item among mapping entries"));
            }
            list.push(scalar(item.trim(), number)?);
            used += 1;
        } else {
            if !list.is_empty() {
                return Err(at(number, "a mapping entry among list items"));
            }
            let (key, rest) = split_key(content, number)?;
            used += 1;
            let value = if rest.starts_with('|') || rest.starts_with('>') {
                let (text, more) = read_block(rest, &lines[used..], first + used, spaces)?;
                used += more;
                text
            } else if rest.is_empty() {
                return Err(at(number, "a nested value deeper than one level"));
            } else {
                scalar(rest, number)?
            };
            if map.insert(key.to_owned(), value).is_some() {
                return Err(at(number, "a key given twice"));
            }
        }
    }
    let value = if !list.is_empty() {
        Value::List(list)
    } else if !map.is_empty() {
        Value::Map(map)
    } else {
        Value::Scalar(String::new())
    };
    Ok((value, used))
}

/// A block scalar: `|` keeps line breaks, `>` folds them into spaces; `-`
/// strips the final break and `+` keeps every trailing one. The block is the
/// lines indented deeper than `parent`.
fn read_block(
    header: &str,
    lines: &[&str],
    first: usize,
    parent: usize,
) -> Result<(String, usize), FrontMatterError> {
    let header_line = first - 1;
    let header = header.split(" #").next().unwrap_or(header).trim_end();
    let (style, chomp) = header.split_at(1);
    let keep = match chomp {
        "" => None,
        "-" => Some(false),
        "+" => Some(true),
        _ => {
            return Err(at(
                header_line,
                "a block scalar header this reader does not accept",
            ));
        }
    };
    let mut used = 0;
    let mut block_indent = None;
    let mut kept: Vec<&str> = Vec::new();
    while used < lines.len() {
        let line = lines[used];
        if line.trim().is_empty() {
            kept.push("");
            used += 1;
            continue;
        }
        let spaces = indent(line, first + used)?;
        if spaces <= parent {
            break;
        }
        let d = *block_indent.get_or_insert(spaces);
        if spaces < d {
            return Err(at(
                first + used,
                "a block line indented less than the first",
            ));
        }
        kept.push(&line[d..]);
        used += 1;
    }
    // Trailing blank lines belong to the block only for `+`; they were
    // consumed either way, since the next key is at a shallower indent.
    let mut trailing = 0;
    while kept.last() == Some(&"") {
        kept.pop();
        trailing += 1;
    }
    let mut text = if style == "|" {
        kept.join("\n")
    } else {
        fold(&kept)
    };
    match keep {
        Some(false) => {}
        None => {
            if !kept.is_empty() {
                text.push('\n');
            }
        }
        Some(true) => {
            if !kept.is_empty() {
                text.push('\n');
            }
            text.push_str(&"\n".repeat(trailing));
        }
    }
    Ok((text, used))
}

/// `>`'s folding: lines joined by a space, a blank line kept as a break.
fn fold(lines: &[&str]) -> String {
    let mut out = String::new();
    let mut previous_blank = true;
    for line in lines {
        if line.is_empty() {
            out.push('\n');
            previous_blank = true;
        } else {
            if !previous_blank {
                out.push(' ');
            }
            out.push_str(line);
            previous_blank = false;
        }
    }
    out
}

/// A scalar on one line: quoted, or plain with a trailing ` #` comment
/// removed. Anything that starts a construct this reader does not accept is
/// refused rather than read as text.
fn scalar(raw: &str, number: usize) -> Result<String, FrontMatterError> {
    if let Some(rest) = raw.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                    continue;
                }
                return after_quote(chars.collect::<String>().as_str(), number).map(|()| out);
            }
            out.push(c);
        }
        return Err(at(number, "an unclosed single quote"));
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    return after_quote(chars.as_str(), number).map(|()| out);
                }
                '\\' => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        let code = u32::from_str_radix(&hex, 16)
                            .ok()
                            .filter(|_| hex.len() == 4)
                            .and_then(char::from_u32)
                            .ok_or_else(|| at(number, "a `\\u` escape that is not a character"))?;
                        out.push(code);
                    }
                    _ => return Err(at(number, "an escape this reader does not accept")),
                },
                c => out.push(c),
            }
        }
        return Err(at(number, "an unclosed double quote"));
    }
    let plain = match raw.find(" #") {
        Some(i) => raw[..i].trim_end(),
        None => raw,
    };
    if let Some(first) = plain.chars().next()
        && matches!(
            first,
            '&' | '*' | '!' | '{' | '[' | '|' | '>' | '%' | '@' | '`' | '#'
        )
    {
        return Err(at(
            number,
            "an anchor, alias, tag, flow collection or reserved character",
        ));
    }
    if plain.contains(": ") {
        return Err(at(number, "a `: ` inside a plain value; quote it"));
    }
    Ok(plain.to_owned())
}

/// After a closing quote, only a comment may follow.
fn after_quote(rest: &str, number: usize) -> Result<(), FrontMatterError> {
    let rest = rest.trim_start();
    if rest.is_empty() || rest.starts_with('#') {
        Ok(())
    } else {
        Err(at(number, "text after a closing quote"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_of<'d>(document: &'d Document, key: &str) -> &'d str {
        match document.fields.get(key) {
            Some(Value::Scalar(s)) => s,
            other => panic!("{key}: {other:?}"),
        }
    }

    // The Agent Skills front matter, with a namespaced metadata mapping, and
    // the body after it.
    #[test]
    fn the_formats_front_matter_is_read() {
        let document = parse(
            "---\n\
             name: release-review\n\
             description: \"Review a release: readiness, notes.\"  # why\n\
             license: 'Apache-2.0'\n\
             metadata:\n  oath/version: 1.2.0\n  oath/recommended-capabilities: filesystem.read, process.exec\n\
             ---\n# Release review\n\nDo the thing.\n",
        )
        .unwrap();
        assert_eq!(scalar_of(&document, "name"), "release-review");
        assert_eq!(
            scalar_of(&document, "description"),
            "Review a release: readiness, notes."
        );
        assert_eq!(scalar_of(&document, "license"), "Apache-2.0");
        let Some(Value::Map(metadata)) = document.fields.get("metadata") else {
            panic!("metadata");
        };
        assert_eq!(metadata["oath/version"], "1.2.0");
        assert_eq!(
            metadata["oath/recommended-capabilities"],
            "filesystem.read, process.exec"
        );
        assert_eq!(document.body, "# Release review\n\nDo the thing.\n");
    }

    // Block scalars, as descriptions are often written.
    #[test]
    fn block_scalars_keep_or_fold_their_lines() {
        let document = parse(
            "---\nname: a\ndescription: >-\n  Folded onto\n  one line.\n\n  New paragraph.\nnotes: |\n  kept\n  as is\n---\n",
        )
        .unwrap();
        assert_eq!(
            scalar_of(&document, "description"),
            "Folded onto one line.\nNew paragraph."
        );
        assert_eq!(scalar_of(&document, "notes"), "kept\nas is\n");
    }

    // What full YAML would expand or reinterpret is refused, never read as
    // text: anchors and aliases, tags, flow collections, a document with no
    // closing marker, a key given twice, and tabs.
    #[test]
    fn constructs_outside_the_subset_are_refused() {
        for (why, text) in [
            ("anchor", "---\nname: &a x\n---\n"),
            ("alias", "---\nname: *a\n---\n"),
            ("tag", "---\nname: !!str x\n---\n"),
            ("flow map", "---\nmetadata: {a: b}\n---\n"),
            ("flow list", "---\ntools: [a, b]\n---\n"),
            ("twice", "---\nname: a\nname: b\n---\n"),
            ("unclosed", "---\nname: a\n"),
            ("no opener", "name: a\n---\n"),
            ("tab", "---\nmetadata:\n\toath/version: 1\n---\n"),
            ("deep", "---\nmetadata:\n  a:\n    b: c\n---\n"),
            ("colon", "---\ndescription: a: b\n---\n"),
            ("quote", "---\nname: 'a\n---\n"),
        ] {
            assert!(parse(text).is_err(), "{why}");
        }
    }

    // A refusal names the line and never quotes the repository's text.
    #[test]
    fn a_refusal_names_the_line_without_quoting_it() {
        let error = parse("---\nname: ok\nsecret: &anchor hunter2\n---\n").unwrap_err();
        assert_eq!(
            error,
            FrontMatterError::Line {
                line: 3,
                reason: "an anchor, alias, tag, flow collection or reserved character"
            }
        );
        assert!(!error.to_string().contains("hunter2"));
    }

    #[test]
    fn front_matter_is_bounded() {
        let text = format!(
            "---\ndescription: {}\n---\n",
            "x".repeat(MAX_FRONT_MATTER_BYTES)
        );
        assert_eq!(parse(&text), Err(FrontMatterError::TooLarge));
    }

    #[test]
    fn a_list_is_read() {
        let document = parse("---\nallowed-tools:\n  - Read\n  - 'Bash(git:*)'\n---\n").unwrap();
        assert_eq!(
            document.fields["allowed-tools"],
            Value::List(vec!["Read".into(), "Bash(git:*)".into()])
        );
    }
}
