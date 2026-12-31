//! The client in its theme: the theme chosen when it opens, its marks and
//! labels on the transcript's messages, its banner, and `:theme`, which lists
//! the themes, switches this client to one, or reads them all again.
//!
//! The client reads no file for it: the command line hands it every theme
//! already read ([`ThemeSettings`]), and `:theme reload` asks the loop to run
//! the command line's reading again ([`Effect::ReloadThemes`]).

use std::fmt;
use std::sync::Arc;

use crate::theme::{Active, Catalog, Depth, Theme};

use super::state::{ClientState, Effect, Kind, Message};

/// Where the theme in use was chosen, for what `:theme` says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chosen {
    /// No setting names one: the default.
    Default,
    /// `[shell] theme`.
    Config,
    /// `[shell.folder_themes]`, for the folder it names.
    Folder(String),
    /// `:theme <name>`, for this client alone.
    Switched,
}

/// The command line's reading of every theme, run again for `:theme
/// reload`.
#[derive(Clone)]
pub struct ThemeSource(pub Arc<dyn Fn() -> Catalog + Send + Sync>);

impl fmt::Debug for ThemeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ThemeSource")
    }
}

impl PartialEq for ThemeSource {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ThemeSource {}

/// What the command line hands the client of themes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeSettings {
    /// Every theme, read.
    pub catalog: Arc<Catalog>,
    /// The theme chosen, by name.
    pub name: String,
    /// Where it was chosen.
    pub chosen: Chosen,
    /// The depth the client draws at; `None` for no colour.
    pub depth: Option<Depth>,
    /// `[shell] banner`.
    pub banner: bool,
    /// `[shell] animate`.
    pub animate: bool,
    /// The reading run again for `:theme reload`; `None` where there is
    /// nothing to read again.
    pub reload: Option<ThemeSource>,
    /// What the command line has to say of the settings: a depth it passed
    /// over.
    pub notes: Vec<String>,
}

impl ThemeSettings {
    /// The built-ins alone, the default chosen: what a client is given
    /// when nothing names a theme.
    #[must_use]
    pub fn built_in(colour: bool) -> Self {
        Self {
            catalog: Arc::new(crate::theme::built_in().clone()),
            name: crate::theme::DEFAULT.to_owned(),
            chosen: Chosen::Default,
            depth: colour.then_some(Depth::Sixteen),
            banner: true,
            animate: true,
            reload: None,
            notes: Vec::new(),
        }
    }
}

/// What the client keeps of its themes.
#[derive(Debug, Clone)]
pub struct Themes {
    /// Every theme, read.
    pub catalog: Arc<Catalog>,
    /// The depth it draws at; `None` for no colour.
    pub depth: Option<Depth>,
    /// Where the theme in use was chosen.
    pub chosen: Chosen,
    /// `[shell] banner`.
    pub banner: bool,
    /// `[shell] animate`: whether anything moves.
    pub animate: bool,
}

impl Themes {
    /// The built-ins, coloured as `colour` says.
    #[must_use]
    pub fn built_in(colour: bool) -> Self {
        let settings = ThemeSettings::built_in(colour);
        Self {
            catalog: settings.catalog,
            depth: settings.depth,
            chosen: settings.chosen,
            banner: settings.banner,
            animate: settings.animate,
        }
    }
}

/// The most refusals a notice names before it counts the rest.
const SHOWN_REFUSALS: usize = 3;

/// `errors` as a notice's lines, the first few whole and the rest counted.
fn refusal_lines(errors: &[oath_core::config_error::ConfigError]) -> Vec<String> {
    let mut lines: Vec<String> = errors
        .iter()
        .take(SHOWN_REFUSALS)
        .map(|error| format!("  {error}"))
        .collect();
    if errors.len() > SHOWN_REFUSALS {
        lines.push(format!(
            "  and {} more: `oath theme check` lists every one",
            errors.len() - SHOWN_REFUSALS
        ));
    }
    lines
}

/// `message`'s text without its mark: the session loop's words begin a
/// prompt with `> ` and an answer with `< `, the line shell's marks, which
/// the theme's replace; a message marked before has its old mark taken off.
fn unmarked(message: &Message, shell: char) -> String {
    match message.mark {
        None => {
            let text = message.text.as_str();
            text.strip_prefix(shell)
                .map_or(text, |rest| rest.strip_prefix(' ').unwrap_or(rest))
                .to_owned()
        }
        Some(old) => message.text.chars().skip(old).collect(),
    }
}

/// `message`'s text behind `mark`, the mark drawn in the prompt's mark's
/// element.
fn remark(message: &mut Message, shell: char, mark: &str) {
    let rest = unmarked(message, shell);
    let mark = super::state::drawable(mark);
    let width = mark.chars().count();
    message.mark = Some(width);
    message.text = format!("{mark}{rest}");
    message.spans = if width > 0 {
        vec![crate::client::markdown::StyleSpan {
            line: 0,
            start: 0,
            end: width,
            element: crate::theme::Element::PromptMark,
        }]
    } else {
        Vec::new()
    };
}

/// `name` as a notice may say it: a theme's name, or nothing of what was
/// typed when it is none.
fn said_name(name: &str) -> String {
    if crate::theme::reader::theme_name(name) {
        format!("the theme {name}")
    } else {
        "a theme of that name".to_owned()
    }
}

impl ClientState {
    /// The client in the theme `settings` chose, its first frame drawn in
    /// it. A chosen theme that cannot be used is not used: the client opens in
    /// the default and says why, and is never kept from opening.
    #[must_use]
    pub fn with_theme(mut self, settings: &ThemeSettings) -> Self {
        self.themes = Themes {
            catalog: Arc::clone(&settings.catalog),
            depth: settings.depth,
            chosen: settings.chosen.clone(),
            banner: settings.banner,
            animate: settings.animate,
        };
        let (theme, refused) = match settings.catalog.usable(&settings.name, settings.depth) {
            Ok(theme) => (Arc::new(theme), None),
            Err(errors) => {
                self.themes.chosen = Chosen::Default;
                (
                    crate::theme::built_in_theme(crate::theme::DEFAULT),
                    Some(errors),
                )
            }
        };
        self.apply(theme);
        if settings.banner && !self.theme.theme().banner.is_empty() {
            self.push(Message::new(Kind::Banner, ""));
        }
        if let Some(errors) = refused {
            let mut lines = vec![format!(
                "{} is not used, and the client opened in the default:",
                said_name(&settings.name)
            )];
            lines.extend(refusal_lines(&errors));
            self.push(Message::new(Kind::Note, &lines.join("\n")));
        }
        for note in &settings.notes {
            self.push(Message::new(Kind::Note, note));
        }
        let notices: Vec<String> = settings
            .catalog
            .notices()
            .into_iter()
            .map(|notice| format!("  {notice}"))
            .collect();
        if !notices.is_empty() {
            let mut lines = vec!["a theme holds keys this build does not read:".to_owned()];
            lines.extend(notices);
            self.push(Message::new(Kind::Note, &lines.join("\n")));
        }
        self
    }

    /// The first message a selection may stand on: the banner is never
    /// selected.
    pub(crate) fn first_selectable(&self) -> usize {
        usize::from(
            self.messages
                .first()
                .is_some_and(|message| message.kind == Kind::Banner),
        )
    }

    /// `message` as the theme draws it: a prompt behind the theme's mark,
    /// an answer beneath its label, a call with its arrows and rail, the
    /// banner's lines.
    pub(crate) fn decorate(&self, message: &mut Message) {
        let theme = self.theme.theme();
        match message.kind {
            Kind::Prompt => remark(message, '>', &theme.marks.prompt),
            // An answer's Markdown drawn behind the theme's mark, and one
            // still arriving drawn as far as it goes.
            Kind::Answer => {
                if message.source.is_none() {
                    message.source = Some(unmarked(message, '<'));
                }
                message.render(&theme.marks.answer);
                message.label.clone_from(&theme.labels.answer);
            }
            Kind::Streaming => {
                if message.source.is_none() {
                    message.source = Some(message.text.clone());
                }
                message.render("");
                message.label.clone_from(&theme.labels.answer);
            }
            Kind::Tool => message.refold(&theme.marks),
            // As far as it has come, or as it was folded.
            Kind::Progress | Kind::Thinking if message.source.is_some() => {
                message.redraw_arriving();
            }
            Kind::Banner => {
                message.text = theme
                    .banner
                    .iter()
                    .map(|(line, _)| line.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            Kind::Turn
            | Kind::Failure
            | Kind::Event
            | Kind::Note
            | Kind::Progress
            | Kind::Thinking
            | Kind::Snapshot => {}
        }
        message.unwrap_rows();
    }

    /// The client drawn in `theme` from now on: every message decorated
    /// again, the view kept where it stood.
    fn apply(&mut self, theme: Arc<Theme>) {
        self.theme = Active::new(theme, self.themes.depth);
        let mut messages = std::mem::take(&mut self.messages);
        for message in &mut messages {
            self.decorate(message);
        }
        self.messages = messages;
        self.offset = self.offset.min(self.max_offset());
        self.research();
    }

    /// The theme the picker's option names drawn, while a theme's picker is
    /// open; a theme that cannot be used is passed over, the one drawn
    /// staying.
    pub(crate) fn preview_picked(&mut self) {
        let Some(picker) = &self.picker else {
            return;
        };
        if !matches!(picker.preview, super::picker::Preview::Theme { .. }) {
            return;
        }
        let Some(name) = picker.chosen().map(|choice| choice.label.clone()) else {
            return;
        };
        if name != self.theme.theme().name
            && let Ok(theme) = self.themes.catalog.usable(&name, self.themes.depth)
        {
            self.apply(Arc::new(theme));
        }
    }

    /// The picker closed with nothing chosen: a theme it previewed put back
    /// for the one in use when it opened.
    pub(crate) fn close_picker(&mut self) {
        let Some(picker) = self.picker.take() else {
            return;
        };
        if let super::picker::Preview::Theme { kept } = picker.preview
            && kept != self.theme.theme().name
            && let Ok(theme) = self.themes.catalog.usable(&kept, self.themes.depth)
        {
            self.apply(Arc::new(theme));
        }
    }

    /// `:theme`: pick from the themes; `:theme <name>`, switch this client
    /// to one; `:theme reload`, read them all again.
    pub(crate) fn theme_command(&mut self, rest: &str) -> Vec<Effect> {
        match rest {
            // Every theme to pick from, each shown as it is moved.
            "" => {
                let current = self.theme.theme().name.clone();
                let items = self
                    .themes
                    .catalog
                    .entries()
                    .iter()
                    .map(|entry| crate::render::Choice {
                        label: entry.name.clone(),
                        // Where a theme of the system's or the person's
                        // comes from, after what it says it is.
                        detail: match &entry.origin {
                            crate::theme::Origin::BuiltIn => entry.description().to_owned(),
                            origin => format!("{}  ({})", entry.description(), origin.word()),
                        },
                        line: format!(":theme {}", entry.name),
                        current: entry.name == current,
                    })
                    .collect();
                // A theme file the client refused is said in the
                // transcript, since the picker cannot offer it.
                let refused: Vec<String> = self
                    .themes
                    .catalog
                    .unnamed()
                    .iter()
                    .map(|refused| format!("  refused: {refused}"))
                    .collect();
                if !refused.is_empty() {
                    let mut lines = vec!["theme files not offered:".to_owned()];
                    lines.extend(refused);
                    self.push(Message::new(Kind::Note, &lines.join("\n")));
                }
                self.picker = Some(super::picker::Picker::new(
                    crate::render::Choices {
                        title: self.theme_picker_title(),
                        items,
                    },
                    super::picker::Preview::Theme { kept: current },
                ));
                Vec::new()
            }
            "reload" => vec![Effect::ReloadThemes],
            name => {
                match self.themes.catalog.usable(name, self.themes.depth) {
                    Ok(theme) => {
                        self.apply(Arc::new(theme));
                        self.themes.chosen = Chosen::Switched;
                        // It lasts for this client: the client writes no
                        // configuration.
                        self.say(format!(
                            "{name}, for this client; `[shell] theme = \"{name}\"` in config.toml \
                             keeps it"
                        ));
                    }
                    Err(errors) => {
                        let mut lines = vec![format!(
                            "{} is not used; the client stays in {}:",
                            said_name(name),
                            self.theme.theme().name
                        )];
                        lines.extend(refusal_lines(&errors));
                        self.push(Message::new(Kind::Note, &lines.join("\n")));
                    }
                }
                Vec::new()
            }
        }
    }

    /// Every theme read again: the one in use kept where it now fails,
    /// saying why.
    pub(crate) fn reloaded(&mut self, catalog: Arc<Catalog>) {
        self.themes.catalog = catalog;
        let name = self.theme.theme().name.clone();
        match self.themes.catalog.usable(&name, self.themes.depth) {
            Ok(theme) => {
                self.apply(Arc::new(theme));
                self.say(format!("the themes are read again; {name} redrawn"));
            }
            Err(errors) => {
                let mut lines = vec![format!(
                    "the themes are read again, and {name} now cannot be used; the client \
                     stays as it was:"
                )];
                lines.extend(refusal_lines(&errors));
                self.push(Message::new(Kind::Note, &lines.join("\n")));
            }
        }
    }

    /// The theme picker's title: what chose the theme in use, where
    /// anything did.
    fn theme_picker_title(&self) -> String {
        match &self.themes.chosen {
            Chosen::Default => "themes".to_owned(),
            Chosen::Config => "themes, chosen by `[shell] theme`".to_owned(),
            Chosen::Folder(folder) => format!(
                "themes, chosen by `[shell.folder_themes]` for {}",
                oath_core::text::reveal(folder)
            ),
            Chosen::Switched => "themes, switched for this client".to_owned(),
        }
    }
}
