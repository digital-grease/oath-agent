//! A theme file read from its text: what it sets, each key it does not read as
//! a notice, and each value it cannot take as a refusal, every one a
//! [`ConfigFault`] naming its key and never its value, for the command line to
//! place in its file.
//!
//! The reader is given text, never a path: the command line reads the
//! files. A theme's strings come from other people, since themes are shared, so
//! each is held to [`decoration`].

use std::collections::BTreeMap;

use oath_core::config_error::{ConfigFault, KeyPath, unknown_keys};
use unicode_width::UnicodeWidthChar as _;

use super::colour::Colour;
use super::element::Element;

/// The largest theme a reader takes, in bytes.
///
/// **Provisional**: many times the largest banner a theme may hold, twenty-four
/// lines of 160 columns, and every other section beside it.
pub const MAX_THEME_BYTES: usize = 64 * 1024;

/// The longest palette name, and the longest theme name, in characters.
pub const MAX_NAME_CHARS: usize = 32;

/// The widest prompt or input mark, in columns.
pub const MAX_MARK_COLUMNS: usize = 4;

/// The widest answer label or verb, in columns; the welcome and the goodbye
/// take [`MAX_BANNER_COLUMNS`].
pub const MAX_LABEL_COLUMNS: usize = 48;

/// The widest spinner face, in columns.
pub const MAX_FACE_COLUMNS: usize = 8;

/// The widest spinner wing, in columns.
pub const MAX_WING_COLUMNS: usize = 4;

/// The most faces, wings or verbs a spinner holds.
///
/// **Provisional**: a skin hold ten faces at most.
pub const MAX_FRAMES: usize = 32;

/// The widest banner line, in columns.
///
/// **Provisional**: wider than any terminal a banner is drawn whole on.
pub const MAX_BANNER_COLUMNS: usize = 160;

/// The most lines a banner holds.
///
/// **Provisional**: a long banner, logo and hero together, is eleven.
pub const MAX_BANNER_LINES: usize = 24;

/// The longest description, in columns.
pub const MAX_DESCRIPTION_COLUMNS: usize = 120;

/// The sections a theme file reads.
pub const FILE_KEYS: &[&str] = &[
    "description",
    "inherits",
    "palette",
    "style",
    "marks",
    "labels",
    "spinner",
    "layout",
    "banner",
];

/// The sections `config.toml`'s `[theme]` reads: a theme file's, but its
/// name's own.
pub const OVERLAY_KEYS: &[&str] = &[
    "palette", "style", "marks", "labels", "spinner", "layout", "banner",
];

/// The keys of a style.
pub const STYLE_KEYS: &[&str] = &["fg", "bg", "bold", "dim", "italic", "underline", "reverse"];

/// The keys of `[marks]`.
pub const MARK_KEYS: &[&str] = &[
    "prompt",
    "answer",
    "input",
    "input_short",
    "rail",
    "folded",
    "opened",
    "call_done",
    "call_failed",
    "call_running",
    "newline",
    "border",
];

/// The keys of `[labels]`.
pub const LABEL_KEYS: &[&str] = &["answer", "welcome", "goodbye"];

/// The keys of `[spinner]`.
pub const SPINNER_KEYS: &[&str] = &["faces", "tool_faces", "wings", "verbs"];

/// The keys of `[layout]`.
pub const LAYOUT_KEYS: &[&str] = &["status"];

/// The keys of a `[[banner]]` line.
pub const BANNER_KEYS: &[&str] = &["text", "style"];

/// A colour as a style names it: a colour, or a palette entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Paint {
    /// A colour itself.
    Colour(Colour),
    /// The palette entry of this name.
    Palette(String),
}

/// A style as a theme writes it: each field it sets, the rest its
/// parent's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    /// The foreground.
    pub fg: Option<Paint>,
    /// The background.
    pub bg: Option<Paint>,
    /// Bold.
    pub bold: Option<bool>,
    /// Dim.
    pub dim: Option<bool>,
    /// Italic.
    pub italic: Option<bool>,
    /// Underlined.
    pub underline: Option<bool>,
    /// Reversed.
    pub reverse: Option<bool>,
}

impl Spec {
    /// This spec with `over`'s fields over it, field by field.
    #[must_use]
    pub fn under(&self, over: &Self) -> Self {
        Self {
            fg: over.fg.clone().or_else(|| self.fg.clone()),
            bg: over.bg.clone().or_else(|| self.bg.clone()),
            bold: over.bold.or(self.bold),
            dim: over.dim.or(self.dim),
            italic: over.italic.or(self.italic),
            underline: over.underline.or(self.underline),
            reverse: over.reverse.or(self.reverse),
        }
    }

    /// The palette entries it names, with the key each is at.
    #[must_use]
    pub fn palette_names(&self) -> Vec<(&'static str, &str)> {
        [("fg", &self.fg), ("bg", &self.bg)]
            .into_iter()
            .filter_map(|(key, paint)| match paint {
                Some(Paint::Palette(name)) => Some((key, name.as_str())),
                _ => None,
            })
            .collect()
    }
}

/// How a pane's border is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BorderKind {
    /// Ratatui's plain lines.
    Plain,
    /// Rounded corners.
    Rounded,
    /// Double lines.
    Double,
    /// Thick lines.
    Thick,
    /// `+`, `-` and `|`.
    Ascii,
    /// No line drawn, the border's cells kept, so nothing moves.
    None,
}

impl BorderKind {
    /// Every kind.
    pub const ALL: [Self; 6] = [
        Self::Plain,
        Self::Rounded,
        Self::Double,
        Self::Thick,
        Self::Ascii,
        Self::None,
    ];

    /// Its word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Rounded => "rounded",
            Self::Double => "double",
            Self::Thick => "thick",
            Self::Ascii => "ascii",
            Self::None => "none",
        }
    }
}

/// A part of the status bar's left side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusPart {
    /// The session's short id.
    Session,
    /// The folder.
    Folder,
    /// The turn's state.
    Turn,
    /// Tokens and cost.
    Usage,
    /// The context's fill.
    Fill,
}

impl StatusPart {
    /// Every part, in the default order.
    pub const ALL: [Self; 5] = [
        Self::Session,
        Self::Folder,
        Self::Turn,
        Self::Usage,
        Self::Fill,
    ];

    /// Its word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Folder => "folder",
            Self::Turn => "turn",
            Self::Usage => "usage",
            Self::Fill => "fill",
        }
    }
}

/// `[marks]` as a theme writes them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarksSpec {
    /// Before the person's prompt in the transcript.
    pub prompt: Option<String>,
    /// Before the agent's answer in the transcript.
    pub answer: Option<String>,
    /// Before what the person types, in the full layout.
    pub input: Option<String>,
    /// The same, in the short layout.
    pub input_short: Option<String>,
    /// Before each line a call returned; empty for none.
    pub rail: Option<String>,
    /// The questions panel folded.
    pub folded: Option<String>,
    /// The questions panel opened.
    pub opened: Option<String>,
    /// Before a call that succeeded.
    pub call_done: Option<String>,
    /// Before a call that failed.
    pub call_failed: Option<String>,
    /// Before a call still running.
    pub call_running: Option<String>,
    /// A newline in a one-line view.
    pub newline: Option<String>,
    /// The borders.
    pub border: Option<BorderKind>,
}

/// `[labels]` as a theme writes them; an empty label is none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelsSpec {
    /// A line above each answer.
    pub answer: Option<String>,
    /// Under the banner.
    pub welcome: Option<String>,
    /// The last line printed when the client leaves.
    pub goodbye: Option<String>,
}

/// `[spinner]` as a theme writes it; an empty list is none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpinnerSpec {
    /// While a model call is out.
    pub faces: Option<Vec<String>>,
    /// While a tool call runs.
    pub tool_faces: Option<Vec<String>>,
    /// Pairs drawn either side of the face.
    pub wings: Option<Vec<(String, String)>>,
    /// Said after oath's own words.
    pub verbs: Option<Vec<String>>,
}

/// One line of a banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BannerLine {
    /// What it says.
    pub text: String,
    /// Its style, `banner`'s where it gives none.
    pub style: Option<Spec>,
}

/// What one theme file, or `config.toml`'s `[theme]`, sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThemeFile {
    /// One line saying what it is.
    pub description: Option<String>,
    /// The theme it starts from.
    pub inherits: Option<String>,
    /// Its named colours.
    pub palette: BTreeMap<String, Colour>,
    /// Its styles, by element.
    pub style: BTreeMap<Element, Spec>,
    /// Its marks.
    pub marks: MarksSpec,
    /// Its labels.
    pub labels: LabelsSpec,
    /// Its spinner.
    pub spinner: SpinnerSpec,
    /// The status bar's parts, in order.
    pub status: Option<Vec<StatusPart>>,
    /// Its banner, whole; an empty one is none.
    pub banner: Option<Vec<BannerLine>>,
}

/// Which of the two a text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A theme file.
    File,
    /// `config.toml`'s `[theme]` table.
    Overlay,
}

/// What a reader made of a text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Read {
    /// What it sets; `None` where a value was refused.
    pub file: Option<ThemeFile>,
    /// Each key it does not read, which a newer build may: noticed, the
    /// rest of the theme used, as `config.toml`'s are.
    pub notices: Vec<ConfigFault>,
    /// Each value it cannot take: the theme is not used.
    pub refusals: Vec<ConfigFault>,
}

/// Read a theme file's text.
#[must_use]
pub fn read(text: &str) -> Read {
    if text.len() > MAX_THEME_BYTES {
        return Read {
            refusals: vec![ConfigFault::new(
                oath_core::config_error::ConfigErrorKind::TooLarge,
                KeyPath::top(),
                format!("is larger than {} KiB", MAX_THEME_BYTES / 1024),
            )],
            ..Read::default()
        };
    }
    let table: toml::Table = match toml::from_str(text) {
        Ok(table) => table,
        Err(error) => {
            return Read {
                refusals: vec![unquoted_colour(text, ConfigFault::from_toml(text, &error))],
                ..Read::default()
            };
        }
    };
    read_table(&table, &KeyPath::top(), Shape::File)
}

/// Read `config.toml`'s `[theme]`, the table at `at`.
#[must_use]
pub fn read_overlay(value: &toml::Value, at: &KeyPath) -> Read {
    match value.as_table() {
        Some(table) => read_table(table, at, Shape::Overlay),
        None => Read {
            refusals: vec![ConfigFault::wrong_type(at.clone(), "is a table")],
            ..Read::default()
        },
    }
}

/// A syntax error on a line holding an unquoted `#rrggbb`, said as what to
/// do: in TOML a `#` begins a comment, so the colour is never read.
fn unquoted_colour(text: &str, fault: ConfigFault) -> ConfigFault {
    let Some(span) = fault.span.clone() else {
        return fault;
    };
    let start = text[..span.start.min(text.len())]
        .rfind('\n')
        .map_or(0, |at| at + 1);
    let line = text[start..].lines().next().unwrap_or("");
    let unquoted = line.split_once('=').is_some_and(|(_, value)| {
        let value = value.trim_start();
        value.starts_with('#')
            && value
                .get(1..7)
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    if unquoted {
        ConfigFault::syntax(
            "a colour is written in quotes, \"#rrggbb\": unquoted, `#` begins a comment",
            Some(span),
        )
    } else {
        fault
    }
}

struct Reader {
    notices: Vec<ConfigFault>,
    refusals: Vec<ConfigFault>,
}

impl Reader {
    fn refuse(&mut self, fault: ConfigFault) {
        self.refusals.push(fault);
    }

    fn table<'v>(
        &mut self,
        value: &'v toml::Value,
        at: &KeyPath,
        known: &[&str],
    ) -> Option<&'v toml::Table> {
        match value.as_table() {
            Some(table) => {
                self.notices.extend(unknown_keys(table, at, known));
                Some(table)
            }
            None => {
                self.refuse(ConfigFault::wrong_type(at.clone(), "is a table"));
                None
            }
        }
    }

    fn string<'v>(&mut self, value: &'v toml::Value, at: &KeyPath) -> Option<&'v str> {
        if let Some(text) = value.as_str() {
            Some(text)
        } else {
            self.refuse(ConfigFault::wrong_type(at.clone(), "is a string"));
            None
        }
    }

    fn boolean(&mut self, value: &toml::Value, at: &KeyPath) -> Option<bool> {
        if let Some(flag) = value.as_bool() {
            Some(flag)
        } else {
            self.refuse(ConfigFault::wrong_type(at.clone(), "is true or false"));
            None
        }
    }

    /// A string a person sees, held to [`decoration`] and at most `max`
    /// columns; with `exactly_one`, one column.
    fn decoration(
        &mut self,
        value: &toml::Value,
        at: &KeyPath,
        max: usize,
        exactly_one: bool,
    ) -> Option<String> {
        let text = self.string(value, at)?;
        match decoration(text) {
            Err(why) => {
                self.refuse(ConfigFault::invalid(at.clone(), why));
                None
            }
            Ok(columns) if exactly_one && columns != 1 => {
                self.refuse(ConfigFault::invalid(
                    at.clone(),
                    "is one character of one column",
                ));
                None
            }
            Ok(columns) if columns > max => {
                self.refuse(ConfigFault::invalid(
                    at.clone(),
                    format!("is at most {max} columns wide"),
                ));
                None
            }
            Ok(_) => Some(text.to_owned()),
        }
    }

    fn decorations(
        &mut self,
        value: &toml::Value,
        at: &KeyPath,
        max: usize,
    ) -> Option<Vec<String>> {
        let Some(items) = value.as_array() else {
            self.refuse(ConfigFault::wrong_type(at.clone(), "is a list of strings"));
            return None;
        };
        if items.len() > MAX_FRAMES {
            self.refuse(ConfigFault::invalid(
                at.clone(),
                format!("holds at most {MAX_FRAMES}"),
            ));
            return None;
        }
        let mut out = Vec::with_capacity(items.len());
        let mut whole = true;
        for (index, item) in items.iter().enumerate() {
            match self.decoration(item, &at.clone().index(index), max, false) {
                Some(text) if !text.is_empty() => out.push(text),
                Some(_) => {
                    self.refuse(ConfigFault::invalid(
                        at.clone().index(index),
                        "is not empty",
                    ));
                    whole = false;
                }
                None => whole = false,
            }
        }
        whole.then_some(out)
    }

    fn paint(&mut self, value: &toml::Value, at: &KeyPath) -> Option<Paint> {
        let word = self.string(value, at)?;
        if let Some(colour) = Colour::parse(word) {
            return Some(Paint::Colour(colour));
        }
        if palette_name(word) {
            return Some(Paint::Palette(word.to_owned()));
        }
        self.refuse(ConfigFault::invalid(
            at.clone(),
            "is a colour (one of the sixteen names, `ansi:N`, `#rrggbb` or `none`) or a palette \
             entry's name",
        ));
        None
    }

    fn spec(&mut self, value: &toml::Value, at: &KeyPath) -> Option<Spec> {
        if value.is_str() {
            return self.paint(value, at).map(|fg| Spec {
                fg: Some(fg),
                ..Spec::default()
            });
        }
        let table = self.table(value, at, STYLE_KEYS)?;
        let mut spec = Spec::default();
        let before = self.refusals.len();
        for (key, value) in table {
            let at = at.clone().key(key);
            match key.as_str() {
                "fg" => spec.fg = self.paint(value, &at),
                "bg" => spec.bg = self.paint(value, &at),
                "bold" => spec.bold = self.boolean(value, &at),
                "dim" => spec.dim = self.boolean(value, &at),
                "italic" => spec.italic = self.boolean(value, &at),
                "underline" => spec.underline = self.boolean(value, &at),
                "reverse" => spec.reverse = self.boolean(value, &at),
                _ => {}
            }
        }
        (self.refusals.len() == before).then_some(spec)
    }
}

fn read_table(table: &toml::Table, top: &KeyPath, shape: Shape) -> Read {
    let mut reader = Reader {
        notices: unknown_keys(
            table,
            top,
            match shape {
                Shape::File => FILE_KEYS,
                Shape::Overlay => OVERLAY_KEYS,
            },
        ),
        refusals: Vec::new(),
    };
    let mut file = ThemeFile::default();
    let at = |key: &str| top.clone().key(key);
    if shape == Shape::File {
        if let Some(value) = table.get("description") {
            file.description =
                reader.decoration(value, &at("description"), MAX_DESCRIPTION_COLUMNS, false);
        }
        if let Some(value) = table.get("inherits")
            && let Some(name) = reader.string(value, &at("inherits"))
        {
            if theme_name(name) {
                file.inherits = Some(name.to_owned());
            } else {
                reader.refuse(ConfigFault::invalid(
                    at("inherits"),
                    "is a theme's name: lower-case letters, digits and hyphens",
                ));
            }
        }
    }
    if let Some(value) = table.get("palette")
        && let Some(palette) = value.as_table()
    {
        for (name, value) in palette {
            let key = at("palette").key(name);
            if !palette_name(name) {
                reader.refuse(ConfigFault::invalid(
                    key,
                    "is a palette name: lower-case letters, digits and `_`, starting with a \
                     letter, and no colour's own name",
                ));
                continue;
            }
            let Some(word) = reader.string(value, &key) else {
                continue;
            };
            match Colour::parse(word) {
                Some(colour) => {
                    file.palette.insert(name.clone(), colour);
                }
                None => reader.refuse(ConfigFault::invalid(
                    key,
                    "is a colour: one of the sixteen names, `ansi:N`, `#rrggbb` or `none`",
                )),
            }
        }
    } else if table.contains_key("palette") {
        reader.refuse(ConfigFault::wrong_type(at("palette"), "is a table"));
    }
    if let Some(value) = table.get("style") {
        let names: Vec<&str> = Element::ALL.iter().map(|e| e.name()).collect();
        if let Some(styles) = reader.table(value, &at("style"), &names) {
            for (name, value) in styles {
                if let Some(element) = Element::named(name)
                    && let Some(spec) = reader.spec(value, &at("style").key(name))
                {
                    file.style.insert(element, spec);
                }
            }
        }
    }
    if let Some(value) = table.get("marks") {
        read_marks(&mut reader, value, &at("marks"), &mut file.marks);
    }
    if let Some(value) = table.get("labels")
        && let Some(labels) = reader.table(value, &at("labels"), LABEL_KEYS)
    {
        for (key, value) in labels {
            // An answer's label stands above every answer, so it is short;
            // the welcome and the goodbye are lines of their own, as wide
            // as a banner's (a long welcome runs to some sixty).
            let max = if key == "answer" {
                MAX_LABEL_COLUMNS
            } else {
                MAX_BANNER_COLUMNS
            };
            let text = reader.decoration(value, &at("labels").key(key), max, false);
            match key.as_str() {
                "answer" => file.labels.answer = text,
                "welcome" => file.labels.welcome = text,
                "goodbye" => file.labels.goodbye = text,
                _ => {}
            }
        }
    }
    if let Some(value) = table.get("spinner") {
        read_spinner(&mut reader, value, &at("spinner"), &mut file.spinner);
    }
    if let Some(value) = table.get("layout")
        && let Some(layout) = reader.table(value, &at("layout"), LAYOUT_KEYS)
        && let Some(value) = layout.get("status")
    {
        file.status = read_status(&mut reader, value, &at("layout").key("status"));
    }
    if let Some(value) = table.get("banner") {
        file.banner = read_banner(&mut reader, value, &at("banner"));
    }
    Read {
        file: reader.refusals.is_empty().then_some(file),
        notices: reader.notices,
        refusals: reader.refusals,
    }
}

fn read_marks(reader: &mut Reader, value: &toml::Value, at: &KeyPath, marks: &mut MarksSpec) {
    let Some(table) = reader.table(value, at, MARK_KEYS) else {
        return;
    };
    for (key, value) in table {
        let here = at.clone().key(key);
        match key.as_str() {
            "prompt" => marks.prompt = reader.decoration(value, &here, MAX_MARK_COLUMNS, false),
            "answer" => marks.answer = reader.decoration(value, &here, MAX_MARK_COLUMNS, false),
            "input" => marks.input = reader.decoration(value, &here, MAX_MARK_COLUMNS, false),
            "input_short" => {
                marks.input_short = reader.decoration(value, &here, MAX_MARK_COLUMNS, false);
            }
            "rail" => {
                // None, or one column: the rail stands in the indent of what
                // a call returned, which is fixed.
                if value.as_str() == Some("") {
                    marks.rail = Some(String::new());
                } else {
                    marks.rail = reader.decoration(value, &here, 1, true);
                }
            }
            "folded" => marks.folded = reader.decoration(value, &here, 1, true),
            "opened" => marks.opened = reader.decoration(value, &here, 1, true),
            "call_done" => marks.call_done = reader.decoration(value, &here, 1, true),
            "call_failed" => marks.call_failed = reader.decoration(value, &here, 1, true),
            "call_running" => marks.call_running = reader.decoration(value, &here, 1, true),
            "newline" => marks.newline = reader.decoration(value, &here, 1, true),
            "border" => {
                if let Some(word) = reader.string(value, &here) {
                    match BorderKind::ALL
                        .into_iter()
                        .find(|kind| kind.as_str() == word)
                    {
                        Some(kind) => marks.border = Some(kind),
                        None => reader.refuse(ConfigFault::invalid(
                            here,
                            "is one of plain, rounded, double, thick, ascii or none",
                        )),
                    }
                }
            }
            _ => {}
        }
    }
}

fn read_spinner(reader: &mut Reader, value: &toml::Value, at: &KeyPath, spinner: &mut SpinnerSpec) {
    let Some(table) = reader.table(value, at, SPINNER_KEYS) else {
        return;
    };
    for (key, value) in table {
        let here = at.clone().key(key);
        match key.as_str() {
            "faces" => spinner.faces = reader.decorations(value, &here, MAX_FACE_COLUMNS),
            "tool_faces" => {
                spinner.tool_faces = reader.decorations(value, &here, MAX_FACE_COLUMNS);
            }
            "verbs" => spinner.verbs = reader.decorations(value, &here, MAX_LABEL_COLUMNS),
            "wings" => spinner.wings = read_wings(reader, value, &here),
            _ => {}
        }
    }
}

fn read_wings(
    reader: &mut Reader,
    value: &toml::Value,
    at: &KeyPath,
) -> Option<Vec<(String, String)>> {
    let Some(items) = value.as_array() else {
        reader.refuse(ConfigFault::wrong_type(
            at.clone(),
            "is a list of pairs of strings",
        ));
        return None;
    };
    if items.len() > MAX_FRAMES {
        reader.refuse(ConfigFault::invalid(
            at.clone(),
            format!("holds at most {MAX_FRAMES}"),
        ));
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    let mut whole = true;
    for (index, item) in items.iter().enumerate() {
        let here = at.clone().index(index);
        match item.as_array().map(Vec::as_slice) {
            Some([left, right]) => {
                let left = reader.decoration(left, &here.clone().index(0), MAX_WING_COLUMNS, false);
                let right =
                    reader.decoration(right, &here.clone().index(1), MAX_WING_COLUMNS, false);
                match (left, right) {
                    (Some(left), Some(right)) => out.push((left, right)),
                    _ => whole = false,
                }
            }
            _ => {
                reader.refuse(ConfigFault::wrong_type(
                    here,
                    "is a pair of strings, left and right",
                ));
                whole = false;
            }
        }
    }
    whole.then_some(out)
}

fn read_status(reader: &mut Reader, value: &toml::Value, at: &KeyPath) -> Option<Vec<StatusPart>> {
    let Some(items) = value.as_array() else {
        reader.refuse(ConfigFault::wrong_type(
            at.clone(),
            "is a list of the status bar's parts",
        ));
        return None;
    };
    let mut parts = Vec::with_capacity(items.len());
    let mut whole = true;
    for (index, item) in items.iter().enumerate() {
        let here = at.clone().index(index);
        let Some(word) = reader.string(item, &here) else {
            whole = false;
            continue;
        };
        match StatusPart::ALL
            .into_iter()
            .find(|part| part.as_str() == word)
        {
            Some(part) if parts.contains(&part) => {
                reader.refuse(ConfigFault::new(
                    oath_core::config_error::ConfigErrorKind::Conflict,
                    here,
                    "names a part named before it",
                ));
                whole = false;
            }
            Some(part) => parts.push(part),
            None => {
                reader.refuse(ConfigFault::invalid(
                    here,
                    "is one of session, folder, turn, usage or fill",
                ));
                whole = false;
            }
        }
    }
    whole.then_some(parts)
}

fn read_banner(reader: &mut Reader, value: &toml::Value, at: &KeyPath) -> Option<Vec<BannerLine>> {
    let Some(items) = value.as_array() else {
        reader.refuse(ConfigFault::wrong_type(
            at.clone(),
            "is a list of `[[banner]]` lines",
        ));
        return None;
    };
    if items.len() > MAX_BANNER_LINES {
        reader.refuse(ConfigFault::invalid(
            at.clone(),
            format!("holds at most {MAX_BANNER_LINES} lines"),
        ));
        return None;
    }
    let mut lines = Vec::with_capacity(items.len());
    let mut whole = true;
    for (index, item) in items.iter().enumerate() {
        let here = at.clone().index(index);
        let Some(table) = reader.table(item, &here, BANNER_KEYS) else {
            whole = false;
            continue;
        };
        let text = match table.get("text") {
            Some(text) => {
                reader.decoration(text, &here.clone().key("text"), MAX_BANNER_COLUMNS, false)
            }
            None => {
                reader.refuse(ConfigFault::invalid(here.clone(), "`text` is required"));
                None
            }
        };
        let style = match table.get("style") {
            Some(style) => reader.spec(style, &here.clone().key("style")).map(Some),
            None => Some(None),
        };
        match (text, style) {
            (Some(text), Some(style)) => lines.push(BannerLine { text, style }),
            _ => whole = false,
        }
    }
    whole.then_some(lines)
}

/// Whether `name` is a palette entry's name: `[a-z][a-z0-9_]*`, at most
/// [`MAX_NAME_CHARS`], and no colour's own name.
#[must_use]
pub fn palette_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && name.chars().count() <= MAX_NAME_CHARS
        && !Colour::is_name(name)
}

/// Whether `name` is a theme's name: `[a-z0-9][a-z0-9-]*`, at most
/// [`MAX_NAME_CHARS`], matched exactly and never folded to fit.
#[must_use]
pub fn theme_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && name.chars().count() <= MAX_NAME_CHARS
}

/// Whether `c` may stand in a theme's string: printable, of one or two columns,
/// and none of the characters that hide, reorder or join text, nor an emoji.
fn allowed(c: char) -> bool {
    let code = u32::from(c);
    !oath_core::text::is_revealed(c)
        // The bidirectional marks, which `reveal` keeps for the scripts
        // that need them, and the Arabic letter mark.
        && !matches!(code, 0x061C | 0x200E | 0x200F)
        // The joiners and the variation selectors, which make one glyph of
        // several whose width terminals disagree on.
        && !matches!(code, 0x200C | 0x200D | 0xFE00..=0xFE0F)
        // The line and paragraph separators.
        && !matches!(code, 0x2028 | 0x2029)
        // Where the emoji are.
        && code < 0x1F000
        && c.width().is_some_and(|columns| columns > 0)
}

/// How many columns `text` takes, as Ratatui measures it, or why a theme
/// may not hold it. The reason never quotes it.
///
/// # Errors
///
/// When it holds a control, a bidirectional or zero-width character, a
/// joiner, a variation selector or an emoji.
pub fn decoration(text: &str) -> Result<usize, &'static str> {
    if text.chars().all(allowed) {
        Ok(text.chars().filter_map(char::width).sum())
    } else {
        Err(
            "holds a character a theme may not: a control, a bidirectional or zero-width \
             character, a joiner, a variation selector or an emoji",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `text` as a TOML basic string's inside: every character but
    /// printable ASCII as its `\\u` escape.
    fn toml_escaped(text: &str) -> String {
        text.chars()
            .map(|c| match u32::from(c) {
                0x20..=0x7E if c != '"' && c != '\\' => c.to_string(),
                code @ 0..=0xFFFF => format!("\\u{code:04X}"),
                code => format!("\\U{code:08X}"),
            })
            .collect()
    }

    fn refused(text: &str) -> Vec<String> {
        let read = read(text);
        assert!(read.file.is_none(), "{text}");
        read.refusals
            .iter()
            .map(|f| format!("{} {}", f.key, f.message))
            .collect()
    }

    #[test]
    fn a_theme_reads_its_sections() {
        let read = read(
            "description = \"slate\"\ninherits = \"nord\"\n[palette]\naccent = \"#6E93BE\"\n\
             [style]\nprompt = { fg = \"accent\", bold = true }\ntool = \"ansi:244\"\n\
             [marks]\nprompt = \"◇ \"\nrail = \"┆\"\nborder = \"rounded\"\n\
             [labels]\nanswer = \" ◆ SLATE \"\n\
             [spinner]\nfaces = [\"(◉)\", \"(◇)\"]\nwings = [[\"⟦◇\", \"◇⟧\"]]\n\
             [layout]\nstatus = [\"session\", \"turn\"]\n\
             [[banner]]\ntext = \"  SLATE\"\nstyle = \"accent\"\n",
        );
        assert!(read.refusals.is_empty(), "{:?}", read.refusals);
        let file = read.file.unwrap();
        assert_eq!(file.inherits.as_deref(), Some("nord"));
        assert_eq!(file.palette["accent"], Colour::Rgb(0x6E, 0x93, 0xBE));
        assert_eq!(
            file.style[&Element::Prompt],
            Spec {
                fg: Some(Paint::Palette("accent".to_owned())),
                bold: Some(true),
                ..Spec::default()
            }
        );
        assert_eq!(
            file.style[&Element::Tool].fg,
            Some(Paint::Colour(Colour::Indexed(244)))
        );
        assert_eq!(file.marks.border, Some(BorderKind::Rounded));
        assert_eq!(file.spinner.wings.unwrap()[0].1, "◇⟧");
        assert_eq!(
            file.status,
            Some(vec![StatusPart::Session, StatusPart::Turn])
        );
        assert_eq!(file.banner.unwrap()[0].text, "  SLATE");
    }

    // A key this build does not read is a notice, the rest used, as
    // `config.toml`'s; a value it cannot take refuses the theme.
    #[test]
    fn an_unknown_key_is_noticed_with_its_nearest_and_the_rest_is_used() {
        let read = read("[style]\npromt = \"cyan\"\ntool = \"blue\"\n[sparkle]\n");
        let file = read.file.expect("used");
        assert_eq!(file.style.len(), 1);
        let notices: Vec<_> = read.notices.iter().map(ToString::to_string).collect();
        assert!(
            notices
                .iter()
                .any(|n| n.contains("promt") && n.contains("\"prompt\"")),
            "{notices:?}"
        );
        assert!(notices.iter().any(|n| n.contains("sparkle")), "{notices:?}");
    }

    #[test]
    fn a_wrong_value_refuses_the_theme_naming_its_key_and_never_its_value() {
        for (text, key) in [
            (
                "[style]\nprompt = { fg = \"chartreuse!\" }\n",
                "style.prompt.fg",
            ),
            (
                "[style]\nprompt = { bold = \"yes\" }\n",
                "style.prompt.bold",
            ),
            ("[palette]\nred = \"#FF0000\"\n", "palette.red"),
            ("[palette]\naccent = \"accentish\"\n", "palette.accent"),
            ("[marks]\nfolded = \"▸▸\"\n", "marks.folded"),
            ("[marks]\nprompt = \"◇◇◇◇◇ \"\n", "marks.prompt"),
            ("[marks]\nborder = \"wavy\"\n", "marks.border"),
            (
                "[layout]\nstatus = [\"turn\", \"turn\"]\n",
                "layout.status[2]",
            ),
            ("[layout]\nstatus = [\"clock\"]\n", "layout.status[1]"),
            ("inherits = \"Nord\"\n", "inherits"),
            ("[spinner]\nwings = [[\"(\"]]\n", "spinner.wings[1]"),
            ("[[banner]]\nstyle = \"bold\"\n", "banner[1]"),
        ] {
            let refusals = refused(text);
            assert!(
                refusals.iter().any(|r| r.starts_with(key)),
                "{text}: {refusals:?}"
            );
            for value in [
                "chartreuse",
                "yes",
                "#FF0000",
                "accentish",
                "wavy",
                "clock",
                "Nord",
            ] {
                if text.contains(value) {
                    assert!(
                        !refusals.iter().any(|r| r.contains(value)),
                        "{text}: {refusals:?}"
                    );
                }
            }
        }
    }

    // An unquoted `#rrggbb` is a comment in TOML; the refusal says to quote it.
    #[test]
    fn an_unquoted_colour_is_refused_saying_to_quote_it() {
        let refusals = read("[palette]\naccent = #6E93BE\n").refusals;
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].message.contains("in quotes"), "{refusals:?}");
        assert!(!refusals[0].message.contains("6E93BE"));
        assert!(refusals[0].span.is_some());
    }

    // Every string a theme holds is untrusted text.
    #[test]
    fn a_string_that_hides_reorders_or_joins_text_is_refused_in_every_field() {
        let hostile = [
            "\u{1b}[2J",
            "a\u{9b}b",
            "a\u{202E}b",
            "a\u{200E}b",
            "a\u{200B}b",
            "a\u{200D}b",
            "a\u{FE0F}",
            "🙂",
            "a\u{0301}",
            "a\tb",
            "a\u{2028}b",
        ];
        for bad in hostile {
            let escaped = toml_escaped(bad);
            for (text, key) in [
                (format!("description = \"{escaped}\"\n"), "description"),
                (format!("[marks]\nprompt = \"{escaped}\"\n"), "marks.prompt"),
                (
                    format!("[labels]\nanswer = \"{escaped}\"\n"),
                    "labels.answer",
                ),
                (
                    format!("[spinner]\nfaces = [\"{escaped}\"]\n"),
                    "spinner.faces[1]",
                ),
                (
                    format!("[spinner]\nverbs = [\"{escaped}\"]\n"),
                    "spinner.verbs[1]",
                ),
                (
                    format!("[spinner]\nwings = [[\"{escaped}\", \")\"]]\n"),
                    "spinner.wings[1][1]",
                ),
                (
                    format!("[[banner]]\ntext = \"{escaped}\"\n"),
                    "banner[1].text",
                ),
            ] {
                let refusals = refused(&text);
                assert!(
                    refusals.iter().any(|r| r.starts_with(key)),
                    "{text}: {refusals:?}"
                );
                assert!(!refusals.iter().any(|r| r.contains(bad)), "{text}: shown");
            }
        }
        // What a Western terminal draws in a column, a runic letter and
        // the geometric shapes among them, is taken.
        assert_eq!(decoration("⟦◆ ᚠ ◆⟧"), Ok(7));
        assert_eq!(decoration("漢"), Ok(2));
    }

    // An answer's label is short; a welcome and a goodbye are lines of their
    // own, as wide as a banner's.
    #[test]
    fn a_welcome_takes_a_banner_lines_width_and_an_answers_label_is_short() {
        let sixty = "good evening. the build is green and the kettle is on.......";
        assert!(
            read(&format!(
                "[labels]\nwelcome = \"{sixty}\"\ngoodbye = \"{sixty}\"\n"
            ))
            .file
            .is_some()
        );
        let refused = refused(&format!("[labels]\nanswer = \"{sixty}\"\n"));
        assert!(
            refused
                .iter()
                .any(|r| r.contains("labels.answer") && r.contains("48")),
            "{refused:?}"
        );
        let wide = "x".repeat(MAX_BANNER_COLUMNS + 1);
        assert!(
            read(&format!("[labels]\nwelcome = \"{wide}\"\n"))
                .file
                .is_none()
        );
    }

    #[test]
    fn a_file_past_its_bound_is_refused_before_it_is_parsed() {
        let text = format!("description = \"x\"\n#{}\n", "a".repeat(MAX_THEME_BYTES));
        let refusals = read(&text).refusals;
        assert_eq!(refusals.len(), 1);
        assert_eq!(
            refusals[0].kind,
            oath_core::config_error::ConfigErrorKind::TooLarge
        );
    }

    #[test]
    fn names_are_matched_as_written() {
        assert!(theme_name("tokyo-night"));
        assert!(theme_name("2bit"));
        for name in ["Nord", "-x", "", "a_b", "a b", &"a".repeat(33)] {
            assert!(!theme_name(name), "{name}");
        }
        assert!(palette_name("on_warn2"));
        for name in ["cyan", "none", "bright_red", "Accent", "_x", "9x"] {
            assert!(!palette_name(name), "{name}");
        }
    }

    #[test]
    fn the_overlay_reads_no_name_of_its_own() {
        let value: toml::Value = toml::from_str::<toml::Table>(
            "[theme]\ninherits = \"nord\"\n[theme.marks]\nborder = \"rounded\"\n",
        )
        .unwrap()["theme"]
            .clone();
        let read = read_overlay(&value, &KeyPath::of(&["theme"]));
        assert_eq!(read.file.unwrap().marks.border, Some(BorderKind::Rounded));
        assert!(
            read.notices
                .iter()
                .any(|n| n.to_string().contains("inherits"))
        );
    }
}
