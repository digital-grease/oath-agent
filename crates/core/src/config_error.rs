//! One shape for a configuration file's refusal.
//!
//! Every reader of a configuration file, `models.toml`, `credentials.toml`,
//! `config.toml`, `harness.toml`, the policy files, the profiles, an
//! integration's and a plugin's files and the evaluation files, says what is
//! wrong in one form, [`ConfigError`]: the file's absolute path, its layer,
//! the line and column where the error has a place, the key's dotted path,
//! a [`ConfigErrorKind`], the reason in words, and for an unknown key the
//! nearest known one. It displays as
//!
//! ```text
//! /home/me/.config/oath/models.toml:12:1: deployments.box: unknown key "contxt_limit"; did you mean "context_limit"?
//! ```
//!
//! **It never quotes a value**, for any reader: a value may be a key pasted
//! in the wrong place, and for a project's file it is a repository's text,
//! which extends the policy files' rule to every file. A key is named only when it reads as a key ([`shown_key`]); a
//! reason is a reader's own words, and what the TOML parser says of a value it could not take is cut back to what it
//! expected ([`ConfigFault::from_toml`]).
//!
//! A reader parses text and does not know where it came from, so it says
//! what it found as a [`ConfigFault`], the key's path and perhaps the span
//! the parser gave; the caller, which knows the file and its layer, makes
//! the [`ConfigError`], which finds the key's place in the text
//! ([`locate`]) when the fault carries none.

use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The furthest an unknown key may be from a known one, in edits, for the
/// known one to be suggested.
///
/// **Provisional**: two edits is a typo, a letter missing, doubled or swapped
/// with its neighbour; further is a guess.
pub const NEAREST_DISTANCE: usize = 2;

/// The longest key a refusal names, in characters.
///
/// **Provisional**: every key this build reads is under 40 characters; one
/// longer is not a typo of one, and a repository's file cannot fill a
/// terminal with it.
pub const MAX_KEY_CHARS: usize = 64;

/// The longest path a refusal shows for a project's file, or one whose
/// layer is not known, in characters, past which it is shortened from its
/// middle, its file's name kept whole ([`crate::text::shorten_path`]);
/// [`ConfigError::path`] keeps it whole.
///
/// **Provisional**, bound on a policy file's path: for the absolute path, which
/// every file of the system's and the person's own directories is shown as
/// whole; a project's deep folder is shortened as it was, so a repository's
/// file still cannot fill a terminal with its path. **Judgment**: where the two
/// memos meet, the later one's whole path for the person's own files, and the
/// earlier one's bound where a repository chose the path.
pub const MAX_SHOWN_PATH_CHARS: usize = 80;

/// The longest reason a refusal gives, in characters, past which it is cut.
///
/// **Provisional**: a reader's reason is a sentence; the bound holds what
/// the TOML parser says to the same.
pub const MAX_MESSAGE_CHARS: usize = 400;

/// Which configuration a file belongs: the system's (`/etc/oath`), the person's
/// (`$XDG_CONFIG_HOME/oath`) or a project's (`.oath/` in a folder). Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub enum ConfigLayer {
    /// The system's, `/etc/oath`.
    System,
    /// The person's, `$XDG_CONFIG_HOME/oath`.
    Person,
    /// A project's, `.oath/` in its folder.
    Project,
}

impl ConfigLayer {
    /// Every layer, order.
    pub const ALL: [Self; 3] = [Self::System, Self::Person, Self::Project];

    /// Its durable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "SYSTEM",
            Self::Person => "PERSON",
            Self::Project => "PROJECT",
        }
    }
}

/// What kind of wrong a refusal names. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub enum ConfigErrorKind {
    /// The text is not TOML, or not UTF-8.
    Syntax,
    /// A key the reader does not read.
    UnknownKey,
    /// A value of another type than its key takes.
    WrongType,
    /// A value of the right type that the key does not take.
    InvalidValue,
    /// The file is larger than its reader reads.
    TooLarge,
    /// The file names no `schema_version`, or one this build does not read.
    Version,
    /// Two keys, or two files, say what cannot both hold.
    Conflict,
}

impl ConfigErrorKind {
    /// Every kind.
    pub const ALL: [Self; 7] = [
        Self::Syntax,
        Self::UnknownKey,
        Self::WrongType,
        Self::InvalidValue,
        Self::TooLarge,
        Self::Version,
        Self::Conflict,
    ];

    /// Its durable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "SYNTAX",
            Self::UnknownKey => "UNKNOWN_KEY",
            Self::WrongType => "WRONG_TYPE",
            Self::InvalidValue => "INVALID_VALUE",
            Self::TooLarge => "TOO_LARGE",
            Self::Version => "VERSION",
            Self::Conflict => "CONFLICT",
        }
    }
}

/// One step of a key's path: a table's key, or an array's item, counted
/// from one as a person counts `[[rule]]` tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// A key in a table.
    Key(String),
    /// An item of an array, from 0 in the path and shown from 1.
    Index(usize),
}

/// A key's path in a file, `deployments.box.context_limit` or `rule[2].effect`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyPath(Vec<Segment>);

impl KeyPath {
    /// The file's top.
    #[must_use]
    pub const fn top() -> Self {
        Self(Vec::new())
    }

    /// The path of `keys`, each a table's key.
    #[must_use]
    pub fn of(keys: &[&str]) -> Self {
        Self(keys.iter().map(|k| Segment::Key((*k).to_owned())).collect())
    }

    /// This path and then `key`.
    #[must_use]
    pub fn key(mut self, key: &str) -> Self {
        self.0.push(Segment::Key(key.to_owned()));
        self
    }

    /// This path and then its array's item `index`, from 0.
    #[must_use]
    pub fn index(mut self, index: usize) -> Self {
        self.0.push(Segment::Index(index));
        self
    }

    /// Its steps.
    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.0
    }

    /// Whether it is the file's top.
    #[must_use]
    pub fn is_top(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for KeyPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, segment) in self.0.iter().enumerate() {
            match segment {
                Segment::Key(key) => {
                    if i > 0 {
                        f.write_str(".")?;
                    }
                    f.write_str(&shown_key(key).unwrap_or_else(|| "<key>".to_owned()))?;
                }
                Segment::Index(index) => write!(f, "[{}]", index + 1)?,
            }
        }
        Ok(())
    }
}

/// `key` as a refusal may name it: letters, digits, `_`, `-` and `.`, at
/// most [`MAX_KEY_CHARS`], and nothing the secret gate would redact
/// ([`crate::secret::redact`]); `None` for anything else, which may be a
/// value pasted where a key belongs and is never echoed.
#[must_use]
pub fn shown_key(key: &str) -> Option<String> {
    let plain = !key.is_empty()
        && key.chars().count() <= MAX_KEY_CHARS
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && matches!(crate::secret::redact(key), std::borrow::Cow::Borrowed(_));
    plain.then(|| key.to_owned())
}

/// An unknown key as a refusal may name it: a key's shape, lowercase
/// letters, digits and `_`, beginning with a letter, at most
/// [`MAX_UNKNOWN_KEY_CHARS`], as every key this build reads is spelt;
/// `None` for anything else. A table's name may hold `-` and `.`
/// ([`shown_key`]); an unknown key that does is not a typo of one this
/// build reads, and may be a credential pasted where a key belongs, as
/// `sk-ant-…` would be.
#[must_use]
pub fn shown_unknown_key(key: &str) -> Option<String> {
    let plain = key.chars().count() <= MAX_UNKNOWN_KEY_CHARS
        && key.starts_with(|c: char| c.is_ascii_lowercase())
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    plain.then(|| key.to_owned()).and_then(|k| shown_key(&k))
}

/// The longest unknown key a refusal names, in characters.
///
/// **Provisional**: the longest key this build reads is 26 characters.
pub const MAX_UNKNOWN_KEY_CHARS: usize = 40;

/// What a reader found wrong in a text, before anyone says which file it
/// is: the kind, the key's path, the reason, the nearest known key for an
/// unknown one, and the span the parser gave, if it gave one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFault {
    /// What kind of wrong.
    pub kind: ConfigErrorKind,
    /// Where: the key, or for an unknown key the table that holds it.
    pub key: KeyPath,
    /// Why, in the reader's words, never a value.
    pub message: String,
    /// For an unknown key, the known key it is nearest, within
    /// [`NEAREST_DISTANCE`].
    pub nearest: Option<String>,
    /// The bytes of the text the parser blamed, where it named them.
    pub span: Option<Range<usize>>,
}

impl ConfigFault {
    /// A fault of `kind` at `key`, for `message`.
    #[must_use]
    pub fn new(kind: ConfigErrorKind, key: KeyPath, message: impl AsRef<str>) -> Self {
        Self {
            kind,
            key,
            message: sanitized(message.as_ref()),
            nearest: None,
            span: None,
        }
    }

    /// An unknown `key` in the table at `table`, which reads `known`.
    #[must_use]
    pub fn unknown_key<'k>(
        table: KeyPath,
        key: &str,
        known: impl IntoIterator<Item = &'k str>,
    ) -> Self {
        let message = shown_unknown_key(key).map_or_else(
            || "a key that is not read".to_owned(),
            |shown| format!("unknown key \"{shown}\""),
        );
        let nearest = shown_unknown_key(key).and_then(|_| nearest(key, known).map(str::to_owned));
        Self {
            nearest,
            ..Self::new(ConfigErrorKind::UnknownKey, table.key(key), message)
        }
    }

    /// A value at `key` of another type than `expected`, which says what it
    /// takes: "is true or false".
    #[must_use]
    pub fn wrong_type(key: KeyPath, expected: impl AsRef<str>) -> Self {
        Self::new(ConfigErrorKind::WrongType, key, expected)
    }

    /// A value at `key` its key does not take, `why` saying what it takes.
    #[must_use]
    pub fn invalid(key: KeyPath, why: impl AsRef<str>) -> Self {
        Self::new(ConfigErrorKind::InvalidValue, key, why)
    }

    /// A text that is not TOML, as the parser said, at the span it named.
    #[must_use]
    pub fn syntax(message: impl AsRef<str>, span: Option<Range<usize>>) -> Self {
        Self {
            span,
            ..Self::new(ConfigErrorKind::Syntax, KeyPath::top(), message)
        }
    }

    /// The fault `error` names in `text`: a syntax error where the text is
    /// not TOML; otherwise what a typed reader refused, its kind read from
    /// the parser's words and its key from the span it gave, and whatever
    /// the parser quoted of a value cut back to what it expected.
    #[must_use]
    pub fn from_toml(text: &str, error: &toml::de::Error) -> Self {
        if let Err(syntax) = toml::de::DeTable::parse(text) {
            return Self::syntax(syntax.message(), syntax.span());
        }
        let span = error.span();
        let at = span
            .as_ref()
            .map_or_else(KeyPath::top, |span| path_at(text, span.start));
        let message = error.message().trim();
        let fault = if let Some(rest) = message.strip_prefix("unknown field `") {
            let (field, rest) = rest.split_once('`').unwrap_or((rest, ""));
            let known = backticked(rest);
            let table = parent_of(at, field);
            Self::unknown_key(table, field, known.iter().map(String::as_str))
        } else if let Some(rest) = message.strip_prefix("missing field `") {
            let field = rest.split_once('`').map_or(rest, |(f, _)| f);
            let key = shown_key(field).unwrap_or_else(|| "a key".to_owned());
            Self::invalid(at, format!("`{key}` is required"))
        } else if let Some(rest) = message.strip_prefix("duplicate field `") {
            let field = rest.split_once('`').map_or(rest, |(f, _)| f);
            let key = shown_key(field).unwrap_or_else(|| "a key".to_owned());
            Self::new(
                ConfigErrorKind::Conflict,
                at,
                format!("`{key}` is given twice"),
            )
        } else if message.starts_with("invalid type") {
            Self::wrong_type(at, format!("is the wrong type: {}", expected(message)))
        } else if message.starts_with("unknown variant") {
            Self::invalid(at, format!("is not one of {}", expected_list(message)))
        } else if message.starts_with("invalid value") || message.starts_with("invalid length") {
            Self::invalid(at, format!("is not valid here: {}", expected(message)))
        } else {
            Self::invalid(at, unquoted(message))
        };
        Self { span, ..fault }
    }

    /// The same fault, with its span.
    #[must_use]
    pub fn at_span(mut self, span: Option<Range<usize>>) -> Self {
        self.span = span;
        self
    }
}

impl fmt::Display for ConfigFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_reason(
            f,
            (!self.key.is_top() && self.kind != ConfigErrorKind::UnknownKey)
                .then(|| self.key.to_string())
                .or_else(|| table_of_unknown(self)),
            &self.message,
            self.nearest.as_deref(),
        )
    }
}

impl std::error::Error for ConfigFault {}

/// A configuration file's refusal, in one shape for every reader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigError {
    /// The file's absolute path.
    pub path: PathBuf,
    /// Its layer, where the reader knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<ConfigLayer>,
    /// The line, from 1, where the error has a place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// The column, from 1, in characters, where the error has a place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    /// The key's dotted path, or for an unknown key its table's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// What kind of wrong.
    pub kind: ConfigErrorKind,
    /// Why, never a value.
    pub message: String,
    /// For an unknown key, the nearest known one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nearest: Option<String>,
}

impl ConfigError {
    /// `fault`, found in `text`, the file at `path` of `layer`: placed at
    /// the span the parser gave or else at its key's, when the key is in
    /// the text.
    #[must_use]
    pub fn in_file(
        path: &Path,
        layer: Option<ConfigLayer>,
        text: &str,
        fault: ConfigFault,
    ) -> Self {
        let span = fault.span.clone().or_else(|| locate(text, &fault.key));
        let (line, column) = span.map_or((None, None), |span| {
            let (line, column) = place(text, span.start);
            (Some(line), Some(column))
        });
        let key = if fault.kind == ConfigErrorKind::UnknownKey {
            table_of_unknown(&fault)
        } else {
            (!fault.key.is_top()).then(|| fault.key.to_string())
        };
        Self {
            path: absolute(path),
            layer,
            line,
            column,
            key,
            kind: fault.kind,
            message: fault.message,
            nearest: fault.nearest,
        }
    }

    /// The file at `path` refused whole, before its text could be read:
    /// unreadable, too large or not UTF-8.
    #[must_use]
    pub fn of_file(
        path: &Path,
        layer: Option<ConfigLayer>,
        kind: ConfigErrorKind,
        message: impl AsRef<str>,
    ) -> Self {
        Self {
            path: absolute(path),
            layer,
            line: None,
            column: None,
            key: None,
            kind,
            message: sanitized(message.as_ref()),
            nearest: None,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let revealed = crate::text::reveal(&self.path.to_string_lossy()).into_owned();
        // A file of the system's or the person's own directories is named
        // whole; a project's, or one whose layer is not known, within the
        // bound, so a repository's path cannot fill a terminal.
        let shown = match self.layer {
            Some(ConfigLayer::System | ConfigLayer::Person) => revealed,
            _ => crate::text::shorten_path(&revealed, MAX_SHOWN_PATH_CHARS),
        };
        f.write_str(&shown)?;
        if let (Some(line), Some(column)) = (self.line, self.column) {
            write!(f, ":{line}:{column}")?;
        }
        f.write_str(": ")?;
        write_reason(f, self.key.clone(), &self.message, self.nearest.as_deref())
    }
}

impl std::error::Error for ConfigError {}

fn write_reason(
    f: &mut fmt::Formatter<'_>,
    key: Option<String>,
    message: &str,
    nearest: Option<&str>,
) -> fmt::Result {
    if let Some(key) = key.filter(|k| !k.is_empty()) {
        write!(f, "{key}: ")?;
    }
    f.write_str(message)?;
    if let Some(nearest) = nearest {
        write!(f, "; did you mean \"{nearest}\"?")?;
    }
    Ok(())
}

/// For an unknown key, the path of the table that holds it, shown.
fn table_of_unknown(fault: &ConfigFault) -> Option<String> {
    if fault.kind != ConfigErrorKind::UnknownKey {
        return None;
    }
    let segments = fault.key.segments();
    let table = KeyPath(segments[..segments.len().saturating_sub(1)].to_vec());
    (!table.is_top()).then(|| table.to_string())
}

/// `path`, absolute: joined to the working directory when it is relative,
/// without reading the disk.
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_owned())
}

/// The line and column, each from 1, the column in characters, of byte
/// `offset` in `text`.
#[must_use]
pub fn place(text: &str, offset: usize) -> (u32, u32) {
    let mut offset = offset.min(text.len());
    while !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let before = &text[..offset];
    let line = before.matches('\n').count() + 1;
    let start = before.rfind('\n').map_or(0, |i| i + 1);
    let column = text[start..offset].chars().count() + 1;
    (
        u32::try_from(line).unwrap_or(u32::MAX),
        u32::try_from(column).unwrap_or(u32::MAX),
    )
}

/// The span of the deepest key of `key` that `text` holds: the key itself
/// where the whole path is there, else the deepest table on the way. `None`
/// for a text that is not TOML or a path of which nothing is there.
#[must_use]
pub fn locate(text: &str, key: &KeyPath) -> Option<Range<usize>> {
    let document = toml::de::DeTable::parse(text).ok()?;
    let mut found = None;
    let mut table = Some(document.get_ref());
    let mut items: Option<&[toml::Spanned<toml::de::DeValue<'_>>]> = None;
    for segment in key.segments() {
        let value = match segment {
            Segment::Key(name) => {
                let (k, v) = table?.iter().find(|(k, _)| k.get_ref() == name)?;
                found = Some(k.span());
                v
            }
            Segment::Index(index) => {
                let item = items?.get(*index)?;
                found = Some(item.span());
                item
            }
        };
        table = value.get_ref().as_table();
        items = value.get_ref().as_array().map(|a| &a[..]);
    }
    found
}

/// The path of the key whose key or value holds byte `offset` of `text`,
/// as deep as one does: what a typed reader's span names.
#[must_use]
pub fn path_at(text: &str, offset: usize) -> KeyPath {
    let Ok(document) = toml::de::DeTable::parse(text) else {
        return KeyPath::top();
    };
    in_table(document.get_ref(), offset, &KeyPath::top()).unwrap_or_default()
}

/// The deepest key under `table`, at `at`, whose key or value holds
/// `offset`. A table's own span is only its header's, so every entry is
/// searched rather than the one whose span holds the offset.
fn in_table(table: &toml::de::DeTable<'_>, offset: usize, at: &KeyPath) -> Option<KeyPath> {
    for (key, value) in table {
        let here = at.clone().key(key.get_ref());
        if key.span().contains(&offset) {
            return Some(here);
        }
        if let Some(deeper) = in_value(value.get_ref(), offset, &here) {
            return Some(deeper);
        }
        if value.span().contains(&offset) {
            return Some(here);
        }
    }
    None
}

fn in_value(value: &toml::de::DeValue<'_>, offset: usize, at: &KeyPath) -> Option<KeyPath> {
    if let Some(table) = value.as_table() {
        return in_table(table, offset, at);
    }
    let array = value.as_array()?;
    for (index, item) in array.iter().enumerate() {
        let here = at.clone().index(index);
        if let Some(deeper) = in_value(item.get_ref(), offset, &here) {
            return Some(deeper);
        }
        if item.span().contains(&offset) {
            return Some(here);
        }
    }
    None
}

/// `at` without its last step when that step is `field`: an unknown key's
/// span names the key itself, and its fault names the table that holds it.
fn parent_of(at: KeyPath, field: &str) -> KeyPath {
    let mut segments = at.0;
    if matches!(segments.last(), Some(Segment::Key(k)) if k == field) {
        segments.pop();
    }
    KeyPath(segments)
}

/// The known key nearest `key`, within [`NEAREST_DISTANCE`] edits (a
/// letter added, removed, changed, or two neighbours swapped), and nearer
/// than the known key is long, so a short key suggests nothing at random;
/// the first of equals, in `known`'s order.
#[must_use]
pub fn nearest<'k>(key: &str, known: impl IntoIterator<Item = &'k str>) -> Option<&'k str> {
    let mut best: Option<(usize, &'k str)> = None;
    for candidate in known {
        if candidate == key {
            continue;
        }
        let distance = edit_distance(key, candidate);
        if distance <= NEAREST_DISTANCE
            && distance < candidate.chars().count()
            && best.is_none_or(|(d, _)| distance < d)
        {
            best = Some((distance, candidate));
        }
    }
    best.map(|(_, k)| k)
}

/// The optimal string alignment distance between `a` and `b`: the edits,
/// each a character added, removed, changed, or two neighbours swapped.
#[must_use]
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut rows = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in rows.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in rows[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut d = (rows[i - 1][j] + 1)
                .min(rows[i][j - 1] + 1)
                .min(rows[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d = d.min(rows[i - 2][j - 2] + 1);
            }
            rows[i][j] = d;
        }
    }
    rows[a.len()][b.len()]
}

/// Every backticked word of `text`, as the parser lists what it expected.
fn backticked(text: &str) -> Vec<String> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// What the parser said it expected, after its last ", expected ", with
/// anything quoted removed.
fn expected(message: &str) -> String {
    message.rsplit_once(", expected ").map_or_else(
        || "another type".to_owned(),
        |(_, expected)| format!("expected {}", unquoted(expected)),
    )
}

/// The names a parser listed as expected, its own words, each backticked.
fn expected_list(message: &str) -> String {
    let names = message
        .rsplit_once("expected ")
        .map(|(_, rest)| backticked(rest))
        .unwrap_or_default();
    if names.is_empty() {
        return "the names this key takes".to_owned();
    }
    names
        .iter()
        .map(|n| format!("`{}`", shown_key(n).unwrap_or_else(|| "<name>".to_owned())))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `text` with whatever it quotes in double quotes, single quotes or
/// backticks replaced by `…`: what a parser quotes may be a value.
fn unquoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut open: Option<char> = None;
    for c in text.chars() {
        match open {
            Some(q) if c == q => {
                out.push('…');
                out.push(q);
                open = None;
            }
            Some(_) => {}
            None if matches!(c, '"' | '`') => {
                out.push(c);
                open = Some(c);
            }
            None => out.push(c),
        }
    }
    if let Some(q) = open {
        out.push('…');
        out.push(q);
    }
    out
}

/// A reason as a refusal gives it: what would read as a credential
/// redacted, what a person cannot see revealed, one line, cut to
/// [`MAX_MESSAGE_CHARS`].
fn sanitized(message: &str) -> String {
    let redacted = crate::secret::redact(message);
    let revealed = crate::text::reveal(&redacted);
    if revealed.chars().count() <= MAX_MESSAGE_CHARS {
        return revealed.into_owned();
    }
    let mut cut: String = revealed.chars().take(MAX_MESSAGE_CHARS).collect();
    cut.push('…');
    cut
}

/// The unknown keys of `table`, the table at `at`, which reads `known`,
/// each a fault naming its nearest known key: for a reader that warns of
/// them or refuses at the first.
#[must_use]
pub fn unknown_keys(table: &toml::Table, at: &KeyPath, known: &[&str]) -> Vec<ConfigFault> {
    table
        .keys()
        .filter(|k| !known.contains(&k.as_str()))
        .map(|k| ConfigFault::unknown_key(at.clone(), k, known.iter().copied()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODELS: &str = "schema_version = 1\n\n[deployments.box]\nmodel = \"box\"\ncontxt_limit = 9\n\n[[rule]]\neffect = \"allow\"\n\n[[rule]]\neffct = \"deny\"\n";

    #[test]
    fn an_unknown_key_names_its_place_its_table_and_the_nearest_known_key() {
        // The path, line and column, the key's path and, for an unknown key,
        // the nearest one; the value never.
        let fault = ConfigFault::unknown_key(
            KeyPath::of(&["deployments", "box"]),
            "contxt_limit",
            ["model", "context_limit", "output_limit"],
        );
        let error = ConfigError::in_file(
            Path::new("/home/me/.config/oath/models.toml"),
            Some(ConfigLayer::Person),
            MODELS,
            fault,
        );
        assert_eq!(
            error.to_string(),
            "/home/me/.config/oath/models.toml:5:1: deployments.box: unknown key \
             \"contxt_limit\"; did you mean \"context_limit\"?"
        );
        assert_eq!(error.kind, ConfigErrorKind::UnknownKey);
        assert!(!error.to_string().contains('9'));
    }

    #[test]
    fn an_array_items_key_is_placed_in_its_own_table() {
        let fault = ConfigFault::unknown_key(
            KeyPath::of(&["rule"]).index(1),
            "effct",
            ["effect", "capability"],
        );
        let error = ConfigError::in_file(Path::new("/p.toml"), None, MODELS, fault);
        assert_eq!(
            error.to_string(),
            "/p.toml:11:1: rule[2]: unknown key \"effct\"; did you mean \"effect\"?"
        );
    }

    #[test]
    fn a_relative_path_is_shown_absolute() {
        let error = ConfigError::of_file(
            Path::new("config.toml"),
            None,
            ConfigErrorKind::TooLarge,
            "larger than 64 bytes",
        );
        assert!(error.path.is_absolute(), "{error}");
    }

    #[test]
    fn a_key_that_does_not_read_as_one_is_never_echoed() {
        // A value pasted where a key belongs is not shown, nor suggested for.
        let fault =
            ConfigFault::unknown_key(KeyPath::top(), "sk-ant-api03 secret value", ["secret"]);
        assert_eq!(fault.nearest, None);
        assert!(!fault.to_string().contains("sk-ant"), "{fault}");
        // Nor one that reads as a key but is a credential's shape.
        let pasted = format!("sk-ant-api03-{}", "x".repeat(24));
        let fault = ConfigFault::unknown_key(KeyPath::top(), &pasted, ["secret"]);
        assert!(!fault.to_string().contains("sk-ant"), "{fault}");
        let long = "a".repeat(MAX_KEY_CHARS + 1);
        assert_eq!(shown_key(&long), None);
        assert_eq!(
            KeyPath::of(&["x", "a b"]).to_string(),
            "x.<key>",
            "a key with a space is a value's shape"
        );
    }

    #[test]
    fn the_nearest_key_is_a_typo_never_a_guess() {
        let known = ["context_limit", "output_limit", "tools", "id"];
        assert_eq!(nearest("contxt_limit", known), Some("context_limit"));
        assert_eq!(nearest("ouptut_limit", known), Some("output_limit"));
        assert_eq!(nearest("toosl", known), Some("tools"));
        // Three edits away, and a key as long as its distance, suggest nothing.
        assert_eq!(nearest("cntxt_lmit", known), None);
        assert_eq!(nearest("xy", known), None);
        assert_eq!(edit_distance("ab", "ba"), 1);
    }

    #[test]
    fn a_syntax_error_is_placed_where_the_parser_stopped() {
        let text = "schema_version = 1\n[undo\nenabled = true\n";
        let error = toml::from_str::<toml::Table>(text).unwrap_err();
        let fault = ConfigFault::from_toml(text, &error);
        assert_eq!(fault.kind, ConfigErrorKind::Syntax);
        let shown = ConfigError::in_file(Path::new("/c.toml"), None, text, fault);
        assert_eq!(shown.line, Some(2), "{shown}");
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Typed {
        schema_version: u32,
        limits: Limits,
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Limits {
        context: u64,
        mode: Mode,
    }

    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    enum Mode {
        Fast,
        Slow,
    }

    #[test]
    fn a_typed_readers_refusal_names_the_key_and_never_the_value() {
        let unknown = "schema_version = 1\n[limits]\ncontxt = 5\nmode = \"Fast\"\n";
        let error = toml::from_str::<Typed>(unknown).unwrap_err();
        let error = ConfigError::in_file(
            Path::new("/h.toml"),
            None,
            unknown,
            ConfigFault::from_toml(unknown, &error),
        );
        assert_eq!(error.kind, ConfigErrorKind::UnknownKey);
        assert_eq!(error.line, Some(3), "{error}");
        assert_eq!(error.key.as_deref(), Some("limits"), "{error}");
        assert_eq!(error.nearest.as_deref(), Some("context"), "{error}");

        let wrong = "schema_version = 1\n[limits]\ncontext = \"secret-text\"\nmode = \"Fast\"\n";
        let error = toml::from_str::<Typed>(wrong).unwrap_err();
        let error = ConfigError::in_file(
            Path::new("/h.toml"),
            None,
            wrong,
            ConfigFault::from_toml(wrong, &error),
        );
        assert_eq!(error.kind, ConfigErrorKind::WrongType, "{error}");
        assert_eq!(error.line, Some(3), "{error}");
        assert_eq!(error.key.as_deref(), Some("limits.context"), "{error}");
        assert!(!error.to_string().contains("secret-text"), "{error}");

        let variant = "schema_version = 1\n[limits]\ncontext = 1\nmode = \"Secretive\"\n";
        let error = toml::from_str::<Typed>(variant).unwrap_err();
        let fault = ConfigFault::from_toml(variant, &error);
        assert_eq!(fault.kind, ConfigErrorKind::InvalidValue);
        assert!(!fault.to_string().contains("Secretive"), "{fault}");
        assert!(fault.to_string().contains("`Fast`"), "{fault}");
    }

    #[test]
    fn a_reason_is_one_line_and_bounded() {
        let fault = ConfigFault::invalid(KeyPath::of(&["a"]), "x\ny".repeat(MAX_MESSAGE_CHARS));
        assert!(!fault.message.contains('\n'));
        assert!(fault.message.chars().count() <= MAX_MESSAGE_CHARS + 1);
    }

    #[test]
    fn a_reason_never_carries_a_credential() {
        let token = format!("ghp_{}1", "a".repeat(35));
        let fault = ConfigFault::invalid(KeyPath::of(&["a"]), format!("was {token}"));
        assert!(!fault.message.contains(&token), "{fault}");
    }

    #[test]
    fn a_credential_shaped_key_is_never_named() {
        // A token in a key's own shape is still never named, as a key, a
        // table's name or a suggestion's subject.
        let token = format!("ghp_{}1", "a".repeat(35));
        let fault = ConfigFault::unknown_key(KeyPath::top(), &token, ["ghp_x"]);
        assert!(!fault.to_string().contains(&token), "{fault}");
        assert_eq!(
            KeyPath::of(&["credentials", &token]).to_string(),
            "credentials.<key>"
        );
        // And one with a hyphen, which no key this build reads holds, though
        // it holds no digit the secret gate would need.
        let pasted = format!("sk-ant-{}", "x".repeat(24));
        let fault = ConfigFault::unknown_key(KeyPath::top(), &pasted, ["secret"]);
        assert!(!fault.to_string().contains("sk-ant"), "{fault}");
    }

    #[test]
    fn the_persons_path_is_shown_whole_and_a_projects_within_its_bound() {
        let deep = format!("/home/me/{}oath/config.toml", "nested/".repeat(20));
        let person = ConfigError::of_file(
            Path::new(&deep),
            Some(ConfigLayer::Person),
            ConfigErrorKind::Syntax,
            "not UTF-8",
        );
        assert!(
            person.to_string().starts_with(&format!("{deep}: ")),
            "{person}"
        );
        let project = ConfigError {
            layer: Some(ConfigLayer::Project),
            ..person
        };
        let shown = project.to_string();
        let path = shown.split(": ").next().unwrap();
        assert!(path.chars().count() <= MAX_SHOWN_PATH_CHARS, "{shown}");
        assert!(path.ends_with("/oath/config.toml"), "{shown}");
        // A character no person can see in a path is written as its escape.
        let hidden = ConfigError::of_file(
            Path::new("/home/me/a\u{202E}b/config.toml"),
            Some(ConfigLayer::Person),
            ConfigErrorKind::Syntax,
            "not UTF-8",
        );
        assert!(!hidden.to_string().contains('\u{202E}'), "{hidden}");
    }

    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct Custom {
        #[serde(deserialize_with = "quoting")]
        name: String,
    }

    fn quoting<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let value = <String as serde::Deserialize>::deserialize(d)?;
        Err(serde::de::Error::custom(format!(
            "\"{value}\" is not allowed"
        )))
    }

    #[test]
    fn a_readers_own_words_lose_whatever_they_quote() {
        let text = "name = \"CANARY-VALUE\"\n";
        let error = toml::from_str::<Custom>(text).unwrap_err();
        let fault = ConfigFault::from_toml(text, &error);
        assert!(!fault.to_string().contains("CANARY"), "{fault}");
        assert!(fault.to_string().contains("is not allowed"), "{fault}");
    }

    #[test]
    fn the_closed_lists_spell_as_the_memo_does() {
        let kinds: Vec<&str> = ConfigErrorKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "SYNTAX",
                "UNKNOWN_KEY",
                "WRONG_TYPE",
                "INVALID_VALUE",
                "TOO_LARGE",
                "VERSION",
                "CONFLICT"
            ]
        );
        for kind in ConfigErrorKind::ALL {
            assert_eq!(
                serde_json::to_value(kind).unwrap(),
                serde_json::Value::String(kind.as_str().to_owned())
            );
        }
        for layer in ConfigLayer::ALL {
            assert_eq!(
                serde_json::to_value(layer).unwrap(),
                serde_json::Value::String(layer.as_str().to_owned())
            );
        }
    }
}
