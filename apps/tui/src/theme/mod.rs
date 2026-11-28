//! Themes for the full-screen client (s of 2026-11-14).
//!
//! A theme styles every element the client draws ([`Element`]) through a
//! palette of named colours, and sets the client's marks, labels, spinner,
//! status-bar order and welcome banner. Themes inherit, so a theme lists
//! only what it changes. This module is the theme's model: its reader from
//! text ([`reader`]), its inheritance ([`Catalog::resolve`]), its depths
//! ([`colour`]) and its check ([`check`]). The command line finds and reads
//! the files and hands the client a [`Catalog`]: nothing here opens a path.
//!
//! **What a theme cannot do**: change oath's words, which are the client's and
//! a theme only decorates, nor hide what a person must read, which [`check`]
//! refuses at the depth the client draws at.

pub mod colour;
pub mod element;
pub mod reader;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use oath_core::config_error::{ConfigError, ConfigErrorKind, ConfigFault, ConfigLayer, KeyPath};
use ratatui::style::{Modifier, Style};

pub use colour::{Colour, Depth};
pub use element::Element;
pub use reader::{BorderKind, Paint, Spec, StatusPart, ThemeFile};

/// The theme every person's and system's theme starts from unless it names
/// another, and the one the client opens in when its chosen theme cannot be
/// used.
pub const DEFAULT: &str = "default";

/// The theme whose styles the client draws with no colour.
pub const MONO: &str = "mono";

/// The furthest an `inherits` chain is followed.
///
/// **Provisional**: deep enough for a family of variants, each changing the
/// last.
pub const MAX_INHERITS: usize = 8;

/// The least contrast a protected element's text may stand at against its
/// background, where both colours are known.
///
/// **Provisional**: a floor that catches text a person cannot see, not
/// taste. A palette's grey comment colour on its own background is often
/// near 1.7 to 1, and a higher floor would refuse palettes people choose
/// on purpose.
pub const CONTRAST_FLOOR: f64 = 1.5;

/// The built-in themes, by name, as TOML, read by the same reader as any
/// other.
pub const BUILT_IN: [(&str, &str); 8] = [
    (DEFAULT, include_str!("builtin/default.toml")),
    (MONO, include_str!("builtin/mono.toml")),
    ("light", include_str!("builtin/light.toml")),
    ("high-contrast", include_str!("builtin/high-contrast.toml")),
    ("catppuccin", include_str!("builtin/catppuccin.toml")),
    ("nord", include_str!("builtin/nord.toml")),
    ("tokyo-night", include_str!("builtin/tokyo-night.toml")),
    ("dracula", include_str!("builtin/dracula.toml")),
];

/// A style resolved: each field set, or left to what is beneath it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Look {
    /// The foreground; `None` the terminal's own.
    pub fg: Option<Colour>,
    /// The background; `None` the terminal's own.
    pub bg: Option<Colour>,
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

impl Look {
    /// This look with `over`'s fields over it.
    #[must_use]
    pub fn patched(self, over: Self) -> Self {
        Self {
            fg: over.fg.or(self.fg),
            bg: over.bg.or(self.bg),
            bold: over.bold.or(self.bold),
            dim: over.dim.or(self.dim),
            italic: over.italic.or(self.italic),
            underline: over.underline.or(self.underline),
            reverse: over.reverse.or(self.reverse),
        }
    }

    fn modifiers(self) -> (Modifier, Modifier) {
        let mut add = Modifier::empty();
        let mut remove = Modifier::empty();
        for (flag, modifier) in [
            (self.bold, Modifier::BOLD),
            (self.dim, Modifier::DIM),
            (self.italic, Modifier::ITALIC),
            (self.underline, Modifier::UNDERLINED),
            (self.reverse, Modifier::REVERSED),
        ] {
            match flag {
                Some(true) => add |= modifier,
                Some(false) => remove |= modifier,
                None => {}
            }
        }
        (add, remove)
    }

    /// The style Ratatui draws for it at `depth`. A layered look also
    /// takes off what it sets false; a whole one only adds, since nothing
    /// is beneath it.
    #[must_use]
    pub fn drawn(self, depth: Depth, layered: bool) -> Style {
        let mut style = Style::new();
        if let Some(fg) = self.fg {
            style = style.fg(fg.sent(depth).drawn());
        }
        if let Some(bg) = self.bg {
            style = style.bg(bg.sent(depth).drawn());
        }
        let (add, remove) = self.modifiers();
        style = style.add_modifier(add);
        if layered {
            style = style.remove_modifier(remove);
        }
        style
    }

    /// What it sends at `depth`, for telling two apart: its colours as
    /// sent and the attributes it sets.
    fn sent(self, depth: Depth) -> (Option<Colour>, Option<Colour>, Modifier) {
        (
            self.fg.map(|c| c.sent(depth)),
            self.bg.map(|c| c.sent(depth)),
            self.modifiers().0,
        )
    }
}

/// The marks a theme draws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marks {
    /// Before the person's prompt in the transcript.
    pub prompt: String,
    /// Before the agent's answer in the transcript.
    pub answer: String,
    /// Before what the person types, in the full layout.
    pub input: String,
    /// The same, in the short layout.
    pub input_short: String,
    /// Before each line a call returned; empty for none.
    pub rail: String,
    /// The questions panel folded.
    pub folded: String,
    /// The questions panel opened.
    pub opened: String,
    /// Before a call that succeeded.
    pub call_done: String,
    /// Before a call that failed, was cancelled or whose outcome is
    /// unknown.
    pub call_failed: String,
    /// Before a call still running.
    pub call_running: String,
    /// A newline in a one-line view.
    pub newline: String,
    /// The borders.
    pub border: BorderKind,
}

impl Default for Marks {
    /// The default theme's: a quiet mark before a prompt and none before an
    /// answer, a call's state as a mark of its own, and rounded borders
    /// (after the client was found blocky).
    fn default() -> Self {
        Self {
            prompt: "› ".to_owned(),
            answer: String::new(),
            input: String::new(),
            input_short: "› ".to_owned(),
            rail: String::new(),
            folded: "▸".to_owned(),
            opened: "▾".to_owned(),
            call_done: "✓".to_owned(),
            call_failed: "✗".to_owned(),
            call_running: "…".to_owned(),
            newline: "↵".to_owned(),
            border: BorderKind::Rounded,
        }
    }
}

/// The labels a theme adds, each `None` for none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Labels {
    /// A line above each answer.
    pub answer: Option<String>,
    /// Under the banner.
    pub welcome: Option<String>,
    /// The last line printed when the client leaves.
    pub goodbye: Option<String>,
}

/// A theme's spinner; empty where it has none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spinner {
    /// While a model call is out.
    pub faces: Vec<String>,
    /// While a tool call runs.
    pub tool_faces: Vec<String>,
    /// Pairs drawn either side of the face.
    pub wings: Vec<(String, String)>,
    /// Said after oath's own words.
    pub verbs: Vec<String>,
}

/// How many of the client's ticks a spinner's wings and verbs hold: three
/// seconds at its 250 ms tick.
///
/// **Provisional**: slow enough to read.
pub const SLOW_TICKS: u64 = 12;

impl Spinner {
    /// Whether it has anything to draw.
    #[must_use]
    pub fn is_some(&self) -> bool {
        !self.faces.is_empty() || !self.tool_faces.is_empty()
    }

    /// The widest frame it draws, in columns, which every frame is padded
    /// to so the words after it never move.
    #[must_use]
    pub fn width(&self) -> usize {
        let widest = |items: &[String]| {
            items
                .iter()
                .map(|item| unicode_width::UnicodeWidthStr::width(item.as_str()))
                .max()
                .unwrap_or(0)
        };
        let left = self
            .wings
            .iter()
            .map(|(l, _)| unicode_width::UnicodeWidthStr::width(l.as_str()))
            .max()
            .unwrap_or(0);
        let right = self
            .wings
            .iter()
            .map(|(_, r)| unicode_width::UnicodeWidthStr::width(r.as_str()))
            .max()
            .unwrap_or(0);
        widest(&self.faces).max(widest(&self.tool_faces)) + left + right
    }

    /// Its frame at `tick`, padded to [`Spinner::width`], `tool` while a
    /// call runs; `None` where it has no face.
    #[must_use]
    pub fn frame(&self, tick: u64, tool: bool) -> Option<String> {
        let faces = if (tool && !self.tool_faces.is_empty()) || self.faces.is_empty() {
            &self.tool_faces
        } else {
            &self.faces
        };
        let pick = |len: usize, at: u64| {
            usize::try_from(at % u64::try_from(len.max(1)).unwrap_or(1)).unwrap_or(0)
        };
        let face = faces.get(pick(faces.len(), tick))?;
        let (left, right) = self
            .wings
            .get(pick(self.wings.len(), tick / SLOW_TICKS))
            .map_or(("", ""), |(l, r)| (l.as_str(), r.as_str()));
        let mut frame = format!("{left}{face}{right}");
        let width = unicode_width::UnicodeWidthStr::width(frame.as_str());
        frame.push_str(&" ".repeat(self.width().saturating_sub(width)));
        Some(frame)
    }

    /// Its verb at `tick`, if it has any.
    #[must_use]
    pub fn verb(&self, tick: u64) -> Option<&str> {
        let len = u64::try_from(self.verbs.len()).ok().filter(|n| *n > 0)?;
        self.verbs
            .get(usize::try_from((tick / SLOW_TICKS) % len).ok()?)
            .map(String::as_str)
    }
}

/// A theme resolved: every element's look, and its marks, labels,
/// spinner, status layout and banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    /// Its name.
    pub name: String,
    /// What it says it is.
    pub description: String,
    looks: Vec<Look>,
    /// Its marks.
    pub marks: Marks,
    /// Its labels.
    pub labels: Labels,
    /// Its spinner.
    pub spinner: Spinner,
    /// The status bar's left parts, in order.
    pub status: Vec<StatusPart>,
    /// Its banner's lines, each with its look.
    pub banner: Vec<(String, Look)>,
}

impl Theme {
    /// `element`'s look: for every element but the selection, all of it,
    /// from `base` down; for the selection, what it draws over another.
    #[must_use]
    pub fn look(&self, element: Element) -> Look {
        self.looks[index(element)]
    }
}

fn index(element: Element) -> usize {
    Element::ALL.iter().position(|e| *e == element).unwrap_or(0)
}

/// Where a theme comes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Compiled into the client.
    BuiltIn,
    /// `/etc/oath/themes/`.
    System(PathBuf),
    /// `$XDG_CONFIG_HOME/oath/themes/`.
    Person(PathBuf),
}

impl Origin {
    /// The file's path; a built-in's is named for where it would be.
    #[must_use]
    pub fn path(&self, name: &str) -> PathBuf {
        match self {
            Self::BuiltIn => PathBuf::from(format!("/oath/built-in/themes/{name}.toml")),
            Self::System(path) | Self::Person(path) => path.clone(),
        }
    }

    /// Its layer, as a refusal names it.
    #[must_use]
    pub const fn layer(&self) -> Option<ConfigLayer> {
        match self {
            Self::BuiltIn => None,
            Self::System(_) => Some(ConfigLayer::System),
            Self::Person(_) => Some(ConfigLayer::Person),
        }
    }

    /// Its word in a listing.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::BuiltIn => "built-in",
            Self::System(_) => "the system's",
            Self::Person(_) => "yours",
        }
    }
}

/// A theme file the command line found: where, and its text or why it
/// could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Its file's stem, the theme's name.
    pub name: String,
    /// Where it is.
    pub origin: Origin,
    /// Its text, or why it was set aside before any was read.
    pub text: Result<String, ConfigError>,
}

/// `config.toml`'s `[theme]` as the command line found it, in one layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundOverlay {
    /// The `config.toml`.
    pub path: PathBuf,
    /// Its layer.
    pub layer: ConfigLayer,
    /// The file's whole text, for placing a refusal.
    pub text: String,
}

/// One theme in a [`Catalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name.
    pub name: String,
    /// Where it comes from.
    pub origin: Origin,
    /// The system's file of the same name it takes the place of.
    pub shadows: Option<PathBuf>,
    text: String,
    /// What it sets, or why it is refused.
    pub read: Result<ThemeFile, Vec<ConfigError>>,
    /// Each key it holds that this build does not read.
    pub notices: Vec<ConfigError>,
}

impl Entry {
    /// What it says it is, or why it is refused, for a listing.
    #[must_use]
    pub fn description(&self) -> String {
        match &self.read {
            Ok(file) => file.description.clone().unwrap_or_default(),
            Err(errors) => errors
                .first()
                .map_or_else(|| "refused".to_owned(), |e| format!("refused: {e}")),
        }
    }

    fn error(&self, fault: ConfigFault) -> ConfigError {
        let fault = placed(&self.text, fault);
        ConfigError::in_file(
            &self.origin.path(&self.name),
            self.origin.layer(),
            &self.text,
            fault,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Overlay {
    path: PathBuf,
    layer: ConfigLayer,
    text: String,
    read: Result<ThemeFile, Vec<ConfigError>>,
}

/// Every theme there is: the built-ins, the system's and the person's, each
/// read or refused, and `config.toml`'s `[theme]` of each layer, applied over
/// whichever is chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    entries: Vec<Entry>,
    /// Files listed as refused that no name can reach: a stem that is no
    /// theme's name, or a built-in's.
    unnamed: Vec<ConfigError>,
    overlays: Vec<Overlay>,
    overlay_notices: Vec<ConfigError>,
}

impl Default for Catalog {
    /// The built-ins alone.
    fn default() -> Self {
        Self::new(Vec::new(), Vec::new())
    }
}

/// The built-ins' catalog, read once.
#[must_use]
pub fn built_in() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(Catalog::default)
}

/// A built-in resolved: `default`, `mono` or another.
///
/// # Panics
///
/// When a built-in does not resolve, which a test refuses to ship.
#[must_use]
pub fn built_in_theme(name: &str) -> Arc<Theme> {
    static THEMES: OnceLock<BTreeMap<&'static str, Arc<Theme>>> = OnceLock::new();
    let themes = THEMES.get_or_init(|| {
        BUILT_IN
            .iter()
            .map(|(name, _)| {
                let theme = built_in()
                    .resolve(name)
                    .unwrap_or_else(|errors| panic!("built-in theme {name}: {errors:?}"));
                (*name, Arc::new(theme))
            })
            .collect()
    });
    Arc::clone(
        themes
            .get(name)
            .or_else(|| themes.get(DEFAULT))
            .expect("the default theme"),
    )
}

impl Catalog {
    /// The catalog of `found` beside the built-ins, the person's taking the
    /// place of the system's of the same name, and `overlays`, the
    /// system's first.
    #[must_use]
    pub fn new(found: Vec<Found>, overlays: Vec<FoundOverlay>) -> Self {
        let mut entries: Vec<Entry> = BUILT_IN
            .iter()
            .map(|(name, text)| entry((*name).to_owned(), Origin::BuiltIn, Ok((*text).to_owned())))
            .collect();
        let mut unnamed = Vec::new();
        let mut found = found;
        // The system's first, so the person's takes its place.
        found.sort_by_key(|f| matches!(f.origin, Origin::Person(_)));
        for file in found {
            let path = file.origin.path(&file.name);
            if !reader::theme_name(&file.name) {
                unnamed.push(ConfigError::of_file(
                    &path,
                    file.origin.layer(),
                    ConfigErrorKind::InvalidValue,
                    "is named as no theme is: a theme's file is named with lower-case letters, \
                     digits and hyphens, at most 32, and `.toml`",
                ));
                continue;
            }
            if BUILT_IN.iter().any(|(name, _)| *name == file.name) {
                unnamed.push(ConfigError::of_file(
                    &path,
                    file.origin.layer(),
                    ConfigErrorKind::Conflict,
                    "takes a built-in theme's name, which no file may: `[theme]` in config.toml \
                     changes a built-in",
                ));
                continue;
            }
            let mut new = entry(file.name.clone(), file.origin, file.text);
            if let Some(at) = entries.iter().position(|e| e.name == new.name) {
                let old = entries.remove(at);
                new.shadows = Some(old.origin.path(&old.name));
            }
            entries.push(new);
        }
        let mut overlay_notices = Vec::new();
        let overlays = overlays
            .into_iter()
            .filter_map(|found| {
                let table: toml::Table = toml::from_str(&found.text).ok()?;
                let value = table.get("theme")?;
                let read = reader::read_overlay(value, &KeyPath::of(&["theme"]));
                let place = |fault| {
                    ConfigError::in_file(&found.path, Some(found.layer), &found.text, fault)
                };
                overlay_notices.extend(read.notices.into_iter().map(place));
                Some(Overlay {
                    read: read
                        .file
                        .ok_or_else(|| read.refusals.into_iter().map(place).collect()),
                    path: found.path,
                    layer: found.layer,
                    text: found.text,
                })
            })
            .collect();
        Self {
            entries,
            unnamed,
            overlays,
            overlay_notices,
        }
    }

    /// Every theme, built-ins first, then by name.
    #[must_use]
    pub fn entries(&self) -> Vec<&Entry> {
        let mut entries: Vec<&Entry> = self.entries.iter().collect();
        entries.sort_by(|a, b| {
            (a.origin != Origin::BuiltIn)
                .cmp(&(b.origin != Origin::BuiltIn))
                .then_with(|| a.name.cmp(&b.name))
        });
        entries
    }

    /// The theme named `name`.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// The files no name reaches, each with why.
    #[must_use]
    pub fn unnamed(&self) -> &[ConfigError] {
        &self.unnamed
    }

    /// Every key a theme or `[theme]` holds that this build does not read.
    #[must_use]
    pub fn notices(&self) -> Vec<&ConfigError> {
        self.entries
            .iter()
            .flat_map(|entry| entry.notices.iter())
            .chain(self.overlay_notices.iter())
            .collect()
    }

    /// The theme named `name`, its chain read and `[theme]` over it.
    ///
    /// # Errors
    ///
    /// Each reason it cannot be used: no theme of the name, a file of its
    /// chain refused, a chain that loops or runs past [`MAX_INHERITS`], a
    /// palette entry no file of it names, or `[theme]` refused.
    pub fn resolve(&self, name: &str) -> Result<Theme, Vec<ConfigError>> {
        let chain = self.chain(name)?;
        let mut layers: Vec<(&ThemeFile, Option<&Entry>, Option<&Overlay>)> = chain
            .iter()
            .rev()
            .map(|(entry, file)| (*file, Some(*entry), None))
            .collect();
        for overlay in &self.overlays {
            match &overlay.read {
                Ok(file) => layers.push((file, None, Some(overlay))),
                Err(errors) => return Err(errors.clone()),
            }
        }
        let mut palette: BTreeMap<&str, Colour> = BTreeMap::new();
        for (file, _, _) in &layers {
            for (key, colour) in &file.palette {
                palette.insert(key.as_str(), *colour);
            }
        }
        // Every palette entry a style names is one some file of the chain
        // gives.
        let mut errors = Vec::new();
        for (file, entry, overlay) in &layers {
            let mut missing = |at: KeyPath| {
                let fault =
                    ConfigFault::invalid(at, "names a palette entry no theme of its chain gives");
                errors.push(match (entry, overlay) {
                    (Some(entry), _) => entry.error(fault),
                    (None, Some(overlay)) => ConfigError::in_file(
                        &overlay.path,
                        Some(overlay.layer),
                        &overlay.text,
                        placed(&overlay.text, fault),
                    ),
                    (None, None) => {
                        ConfigError::of_file(Path::new("/"), None, fault.kind, fault.message)
                    }
                });
            };
            let top = if overlay.is_some() {
                KeyPath::of(&["theme"])
            } else {
                KeyPath::top()
            };
            for (element, spec) in &file.style {
                for (key, name) in spec.palette_names() {
                    if !palette.contains_key(name) {
                        missing(top.clone().key("style").key(element.name()).key(key));
                    }
                }
            }
            for (at, line) in file.banner.iter().flatten().enumerate() {
                for (key, name) in line.style.iter().flat_map(Spec::palette_names) {
                    if !palette.contains_key(name) {
                        missing(top.clone().key("banner").index(at).key("style").key(key));
                    }
                }
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let paint = |paint: &Option<Paint>| match paint {
            Some(Paint::Colour(colour)) => Some(*colour),
            Some(Paint::Palette(name)) => palette.get(name.as_str()).copied(),
            None => None,
        };
        let look_of = |spec: &Spec| Look {
            fg: paint(&spec.fg),
            bg: paint(&spec.bg),
            bold: spec.bold,
            dim: spec.dim,
            italic: spec.italic,
            underline: spec.underline,
            reverse: spec.reverse,
        };
        let mut specs: BTreeMap<Element, Spec> = BTreeMap::new();
        let mut marks = reader::MarksSpec::default();
        let mut labels = reader::LabelsSpec::default();
        let mut spinner = reader::SpinnerSpec::default();
        let mut status = None;
        let mut banner = None;
        for (file, _, _) in &layers {
            for (element, spec) in &file.style {
                let merged = specs
                    .get(element)
                    .map_or_else(|| spec.clone(), |old| old.under(spec));
                specs.insert(*element, merged);
            }
            let m = &file.marks;
            marks = reader::MarksSpec {
                prompt: m.prompt.clone().or(marks.prompt),
                answer: m.answer.clone().or(marks.answer),
                input: m.input.clone().or(marks.input),
                input_short: m.input_short.clone().or(marks.input_short),
                rail: m.rail.clone().or(marks.rail),
                folded: m.folded.clone().or(marks.folded),
                opened: m.opened.clone().or(marks.opened),
                call_done: m.call_done.clone().or(marks.call_done),
                call_failed: m.call_failed.clone().or(marks.call_failed),
                call_running: m.call_running.clone().or(marks.call_running),
                newline: m.newline.clone().or(marks.newline),
                border: m.border.or(marks.border),
            };
            let l = &file.labels;
            labels = reader::LabelsSpec {
                answer: l.answer.clone().or(labels.answer),
                welcome: l.welcome.clone().or(labels.welcome),
                goodbye: l.goodbye.clone().or(labels.goodbye),
            };
            let s = &file.spinner;
            spinner = reader::SpinnerSpec {
                faces: s.faces.clone().or(spinner.faces),
                tool_faces: s.tool_faces.clone().or(spinner.tool_faces),
                wings: s.wings.clone().or(spinner.wings),
                verbs: s.verbs.clone().or(spinner.verbs),
            };
            if file.status.is_some() {
                status.clone_from(&file.status);
            }
            if file.banner.is_some() {
                banner.clone_from(&file.banner);
            }
        }
        let mut looks = vec![Look::default(); Element::ALL.len()];
        for element in Element::ALL {
            let own = specs.get(&element).map(look_of).unwrap_or_default();
            looks[index(element)] = match element.parent() {
                Some(parent) => looks[index(parent)].patched(own),
                None => own,
            };
        }
        let defaults = Marks::default();
        let banner_look = looks[index(Element::Banner)];
        let welcome = labels.welcome.clone().filter(|w| !w.is_empty());
        let mut banner_lines: Vec<(String, Look)> = banner
            .unwrap_or_default()
            .into_iter()
            .map(|line| {
                let look = line
                    .style
                    .as_ref()
                    .map_or(banner_look, |spec| banner_look.patched(look_of(spec)));
                (line.text, look)
            })
            .collect();
        if let Some(welcome) = &welcome {
            banner_lines.push((welcome.clone(), looks[index(Element::Welcome)]));
        }
        let own = chain.first().map(|(_, file)| *file);
        Ok(Theme {
            name: name.to_owned(),
            description: own
                .and_then(|file| file.description.clone())
                .unwrap_or_default(),
            looks,
            marks: Marks {
                prompt: marks.prompt.unwrap_or(defaults.prompt),
                answer: marks.answer.unwrap_or(defaults.answer),
                input: marks.input.unwrap_or(defaults.input),
                input_short: marks.input_short.unwrap_or(defaults.input_short),
                rail: marks.rail.unwrap_or(defaults.rail),
                folded: marks.folded.unwrap_or(defaults.folded),
                opened: marks.opened.unwrap_or(defaults.opened),
                call_done: marks.call_done.unwrap_or(defaults.call_done),
                call_failed: marks.call_failed.unwrap_or(defaults.call_failed),
                call_running: marks.call_running.unwrap_or(defaults.call_running),
                newline: marks.newline.unwrap_or(defaults.newline),
                border: marks.border.unwrap_or(defaults.border),
            },
            labels: Labels {
                answer: labels.answer.filter(|a| !a.is_empty()),
                welcome,
                goodbye: labels.goodbye.filter(|g| !g.is_empty()),
            },
            spinner: Spinner {
                faces: spinner.faces.unwrap_or_default(),
                tool_faces: spinner.tool_faces.unwrap_or_default(),
                wings: spinner.wings.unwrap_or_default(),
                verbs: spinner.verbs.unwrap_or_default(),
            },
            status: status.unwrap_or_else(|| StatusPart::ALL.to_vec()),
            banner: banner_lines,
        })
    }

    /// The theme `name` and each it inherits from, itself first.
    fn chain(&self, name: &str) -> Result<Vec<(&Entry, &ThemeFile)>, Vec<ConfigError>> {
        let mut chain: Vec<(&Entry, &ThemeFile)> = Vec::new();
        let mut next = Some(name.to_owned());
        while let Some(name) = next {
            let Some(entry) = self.entry(&name) else {
                return Err(vec![match chain.last() {
                    Some((child, _)) => child.error(ConfigFault::invalid(
                        KeyPath::of(&["inherits"]),
                        "names no theme there is",
                    )),
                    None => ConfigError::of_file(
                        Path::new(&format!("/oath/themes/{name}.toml")),
                        None,
                        ConfigErrorKind::InvalidValue,
                        "no theme of this name: `oath theme list` lists them",
                    ),
                }]);
            };
            if chain.iter().any(|(seen, _)| seen.name == entry.name) {
                return Err(vec![chain[chain.len() - 1].0.error(ConfigFault::new(
                    ConfigErrorKind::Conflict,
                    KeyPath::of(&["inherits"]),
                    "comes back to a theme its chain began from",
                ))]);
            }
            if chain.len() > MAX_INHERITS {
                return Err(vec![chain[0].0.error(ConfigFault::invalid(
                    KeyPath::of(&["inherits"]),
                    format!("starts a chain more than {MAX_INHERITS} themes deep"),
                ))]);
            }
            let file = match &entry.read {
                Ok(file) => file,
                Err(errors) => return Err(errors.clone()),
            };
            next = match (&file.inherits, &entry.origin) {
                (Some(parent), _) => Some(parent.clone()),
                // A built-in that names none starts from nothing; a
                // person's or the system's from the default.
                (None, Origin::BuiltIn) => None,
                (None, _) => Some(DEFAULT.to_owned()),
            };
            chain.push((entry, file));
        }
        Ok(chain)
    }

    /// `theme` resolved and checked at `depth`: refused where refuses it, each
    /// reason placed in the theme's own file.
    ///
    /// # Errors
    ///
    /// As [`Catalog::resolve`], and each [`check`] problem.
    pub fn usable(&self, name: &str, depth: Option<Depth>) -> Result<Theme, Vec<ConfigError>> {
        let theme = self.resolve(name)?;
        let Some(depth) = depth else {
            // With no colour the client draws `mono`'s styles, which are
            // checked as a built-in.
            return Ok(theme);
        };
        let problems = check(&theme, depth);
        if problems.is_empty() {
            return Ok(theme);
        }
        let entry = self.entry(name);
        Err(problems
            .into_iter()
            .map(|problem| {
                let fault = ConfigFault::invalid(
                    KeyPath::of(&["style", problem.element.name()]),
                    &problem.why,
                );
                match entry {
                    Some(entry) => entry.error(fault),
                    None => ConfigError::of_file(Path::new("/"), None, fault.kind, &fault.message),
                }
            })
            .collect())
    }

    /// The theme `name` as a theme file, every element, mark and colour of
    /// it, each value marked with the theme that set it; with no colour codes,
    /// since it is printed.
    ///
    /// # Errors
    ///
    /// As [`Catalog::resolve`].
    pub fn show(&self, name: &str) -> Result<String, Vec<ConfigError>> {
        let theme = self.resolve(name)?;
        let chain = self.chain(name)?;
        // The theme that set a value last, with its line: `[theme]` over
        // the chain, the theme itself over what it inherits.
        let setter = |key: &KeyPath, set: &dyn Fn(&ThemeFile) -> bool| -> String {
            let line = |text: &str, key: &KeyPath| {
                oath_core::config_error::locate(text, key).map_or_else(String::new, |span| {
                    format!(":{}", oath_core::config_error::place(text, span.start).0)
                })
            };
            for overlay in self.overlays.iter().rev() {
                if let Ok(file) = &overlay.read
                    && set(file)
                {
                    let mut at = KeyPath::of(&["theme"]);
                    for segment in key.segments() {
                        if let oath_core::config_error::Segment::Key(k) = segment {
                            at = at.key(k);
                        }
                    }
                    return format!(
                        "[theme] in {}{}",
                        overlay.path.display(),
                        line(&overlay.text, &at)
                    );
                }
            }
            for (entry, file) in &chain {
                if set(file) {
                    return format!("{}{}", entry.name, line(&entry.text, key));
                }
            }
            "inherited".to_owned()
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# {name}, resolved: every value, and the theme that set it."
        );
        if !theme.description.is_empty() {
            let _ = writeln!(out, "description = {}", quoted(&theme.description));
        }
        let mut palette: BTreeMap<String, Colour> = BTreeMap::new();
        for (_, file) in chain.iter().rev() {
            palette.extend(file.palette.iter().map(|(k, v)| (k.clone(), *v)));
        }
        for overlay in &self.overlays {
            if let Ok(file) = &overlay.read {
                palette.extend(file.palette.iter().map(|(k, v)| (k.clone(), *v)));
            }
        }
        if !palette.is_empty() {
            out.push_str("\n[palette]\n");
            for (key, colour) in &palette {
                let from = setter(&KeyPath::of(&["palette", key]), &|f: &ThemeFile| {
                    f.palette.contains_key(key)
                });
                let _ = writeln!(out, "{key} = \"{colour}\"  # {from}");
            }
        }
        out.push_str("\n[style]\n");
        for element in Element::ALL {
            let look = theme.look(element);
            let from = setter(
                &KeyPath::of(&["style", element.name()]),
                &|f: &ThemeFile| f.style.contains_key(&element),
            );
            let _ = writeln!(out, "{} = {}  # {from}", element.name(), look_toml(look));
        }
        let m = &theme.marks;
        out.push_str("\n[marks]\n");
        for (key, value) in [
            ("prompt", &m.prompt),
            ("answer", &m.answer),
            ("input", &m.input),
            ("input_short", &m.input_short),
            ("rail", &m.rail),
            ("folded", &m.folded),
            ("opened", &m.opened),
            ("call_done", &m.call_done),
            ("call_failed", &m.call_failed),
            ("call_running", &m.call_running),
            ("newline", &m.newline),
        ] {
            let _ = writeln!(out, "{key} = {}", quoted(value));
        }
        let _ = writeln!(out, "border = \"{}\"", m.border.as_str());
        let l = &theme.labels;
        out.push_str("\n[labels]\n");
        for (key, value) in [
            ("answer", &l.answer),
            ("welcome", &l.welcome),
            ("goodbye", &l.goodbye),
        ] {
            let _ = writeln!(out, "{key} = {}", quoted(value.as_deref().unwrap_or("")));
        }
        let s = &theme.spinner;
        out.push_str("\n[spinner]\n");
        let list = |items: &[String]| {
            let items: Vec<String> = items.iter().map(|i| quoted(i)).collect();
            format!("[{}]", items.join(", "))
        };
        let _ = writeln!(out, "faces = {}", list(&s.faces));
        let _ = writeln!(out, "tool_faces = {}", list(&s.tool_faces));
        let wings: Vec<String> = s
            .wings
            .iter()
            .map(|(l, r)| format!("[{}, {}]", quoted(l), quoted(r)))
            .collect();
        let _ = writeln!(out, "wings = [{}]", wings.join(", "));
        let _ = writeln!(out, "verbs = {}", list(&s.verbs));
        out.push_str("\n[layout]\n");
        let parts: Vec<String> = theme
            .status
            .iter()
            .map(|p| format!("\"{}\"", p.as_str()))
            .collect();
        let _ = writeln!(out, "status = [{}]", parts.join(", "));
        let shown = theme
            .banner
            .len()
            .saturating_sub(usize::from(theme.labels.welcome.is_some()));
        for (text, look) in theme.banner.iter().take(shown) {
            let _ = write!(
                out,
                "\n[[banner]]\ntext = {}\nstyle = {}\n",
                quoted(text),
                look_toml(*look)
            );
        }
        Ok(out)
    }
}

fn entry(name: String, origin: Origin, text: Result<String, ConfigError>) -> Entry {
    let text = match text {
        Ok(text) => text,
        Err(error) => {
            return Entry {
                name,
                origin,
                shadows: None,
                text: String::new(),
                read: Err(vec![error]),
                notices: Vec::new(),
            };
        }
    };
    let read = reader::read(&text);
    let path = origin.path(&name);
    let place = |fault| ConfigError::in_file(&path, origin.layer(), &text, fault);
    let notices = read.notices.into_iter().map(place).collect();
    let read = read
        .file
        .ok_or_else(|| read.refusals.into_iter().map(place).collect());
    Entry {
        name,
        origin,
        shadows: None,
        text,
        read,
        notices,
    }
}

/// `fault` placed at the deepest key of its path that `text` holds, where
/// it carries no place of its own: a palette entry a string style names
/// is placed at the style, which holds no `fg` key.
fn placed(text: &str, fault: ConfigFault) -> ConfigFault {
    if fault.span.is_some() {
        return fault;
    }
    let segments = fault.key.segments().to_vec();
    let span = (1..=segments.len()).rev().find_map(|len| {
        let mut key = KeyPath::top();
        for segment in &segments[..len] {
            key = match segment {
                oath_core::config_error::Segment::Key(k) => key.key(k),
                oath_core::config_error::Segment::Index(i) => key.index(*i),
            };
        }
        oath_core::config_error::locate(text, &key)
    });
    fault.at_span(span)
}

/// `text` as a TOML basic string. A theme's strings hold no control
/// character, so a quote and a backslash are all there is to escape.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// `look` as a theme's style table.
fn look_toml(look: Look) -> String {
    let mut fields = Vec::new();
    if let Some(fg) = look.fg {
        fields.push(format!("fg = \"{fg}\""));
    }
    if let Some(bg) = look.bg {
        fields.push(format!("bg = \"{bg}\""));
    }
    for (key, flag) in [
        ("bold", look.bold),
        ("dim", look.dim),
        ("italic", look.italic),
        ("underline", look.underline),
        ("reverse", look.reverse),
    ] {
        if let Some(flag) = flag {
            fields.push(format!("{key} = {flag}"));
        }
    }
    if fields.is_empty() {
        "{}".to_owned()
    } else {
        format!("{{ {} }}", fields.join(", "))
    }
}

/// What [`check`] found wrong with one element.
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    /// The element.
    pub element: Element,
    /// Why, in words, naming no colour.
    pub why: String,
}

/// The contrast of each protected element where it can be measured at
/// `depth`, for `oath theme check` to print: `None` where either colour is the
/// terminal's own.
#[must_use]
pub fn contrasts(theme: &Theme, depth: Depth) -> Vec<(Element, Option<f64>)> {
    Element::ALL
        .into_iter()
        .filter(|element| element.protected())
        .map(|element| {
            (
                element,
                measured(theme.look(element), depth).and_then(|m| m.ratio),
            )
        })
        .collect()
}

struct Measured {
    equal: bool,
    ratio: Option<f64>,
}

/// `look`'s text against its background at `depth`: whether the two are
/// one colour as sent, and where both are known, their contrast, `dim`
/// taken halfway and `reverse` swapping the two. `None` where either is the
/// terminal's own.
fn measured(look: Look, depth: Depth) -> Option<Measured> {
    let fg = look.fg?.sent(depth);
    let bg = look.bg?.sent(depth);
    if fg == Colour::Reset || bg == Colour::Reset {
        return None;
    }
    let (fg, bg) = if look.reverse == Some(true) {
        (bg, fg)
    } else {
        (fg, bg)
    };
    let ratio = match (fg.known(), bg.known()) {
        (Some(f), Some(b)) => {
            let f = if look.dim == Some(true) {
                colour::halfway(f, b)
            } else {
                f
            };
            Some(colour::contrast(f, b))
        }
        _ => None,
    };
    Some(Measured {
        equal: fg == bg,
        ratio,
    })
}

/// What a theme does at `depth` refuses: a protected element's text the colour
/// of its background, or under [`CONTRAST_FLOOR`] against it; a set of
/// [`element::DISTINCT`] two of which draw alike; a selection that changes
/// nothing.
#[must_use]
pub fn check(theme: &Theme, depth: Depth) -> Vec<Problem> {
    let mut problems = Vec::new();
    for element in Element::ALL.into_iter().filter(|e| e.protected()) {
        let Some(measured) = measured(theme.look(element), depth) else {
            continue;
        };
        if measured.equal {
            problems.push(Problem {
                element,
                why: format!("draws its text in its background's colour at {depth}"),
            });
        } else if let Some(ratio) = measured.ratio
            && ratio < CONTRAST_FLOOR
        {
            problems.push(Problem {
                element,
                why: format!(
                    "draws its text at {ratio:.2} to 1 against its background at {depth}, under \
                     the floor of {CONTRAST_FLOOR} to 1"
                ),
            });
        }
    }
    for set in element::DISTINCT {
        for (at, a) in set.iter().enumerate() {
            for b in &set[at + 1..] {
                if theme.look(*a).sent(depth) == theme.look(*b).sent(depth) {
                    problems.push(Problem {
                        element: *b,
                        why: format!(
                            "draws as {} does at {depth}, so the two cannot be told apart",
                            a.name()
                        ),
                    });
                }
            }
        }
    }
    let base = theme.look(Element::Base);
    if base.patched(theme.look(Element::Selection)).sent(depth) == base.sent(depth) {
        problems.push(Problem {
            element: Element::Selection,
            why: format!("changes nothing at {depth}, so a selected message cannot be seen"),
        });
    }
    problems
}

/// A theme ready to draw: its looks as Ratatui styles at the depth the
/// client draws at, or `mono`'s with no colour.
#[derive(Debug, Clone)]
pub struct Active {
    theme: Arc<Theme>,
    styles: Vec<Style>,
    banner: Vec<Style>,
    colour: bool,
}

impl Active {
    /// `theme` drawn at `depth`; with `None`, no colour, `mono`'s styles
    /// with `theme`'s marks, labels, spinner, layout and banner text.
    #[must_use]
    pub fn new(theme: Arc<Theme>, depth: Option<Depth>) -> Self {
        let (source, drawn_at) = match depth {
            Some(depth) => (Arc::clone(&theme), depth),
            None => (built_in_theme(MONO), Depth::Sixteen),
        };
        // Every element's style takes off what it sets false: a run of a
        // line is drawn over the line's own style, a call's mark and what
        // it acted on over its dim line among them, and must not keep what
        // the line's style added.
        let styles = Element::ALL
            .into_iter()
            .map(|element| source.look(element).drawn(drawn_at, true))
            .collect();
        // A banner line's own look with colour; `banner`'s of `mono`
        // without.
        let banner = theme
            .banner
            .iter()
            .map(|(_, look)| match depth {
                Some(depth) => look.drawn(depth, false),
                None => source.look(Element::Banner).drawn(drawn_at, false),
            })
            .collect();
        Self {
            theme,
            styles,
            banner,
            colour: depth.is_some(),
        }
    }

    /// The built-in default, with colour or without: what a client is
    /// drawn in before it is given another.
    #[must_use]
    pub fn built_in(colour: bool) -> Self {
        Self::new(built_in_theme(DEFAULT), colour.then_some(Depth::Sixteen))
    }

    /// `element`'s style.
    #[must_use]
    pub fn style(&self, element: Element) -> Style {
        self.styles[index(element)]
    }

    /// The theme.
    #[must_use]
    pub fn theme(&self) -> &Theme {
        &self.theme
    }

    /// The style of the banner's line `at`.
    #[must_use]
    pub fn banner_style(&self, at: usize) -> Style {
        self.banner.get(at).copied().unwrap_or_default()
    }

    /// Whether it draws in colour.
    #[must_use]
    pub fn colour(&self) -> bool {
        self.colour
    }
}

#[cfg(test)]
mod tests;
