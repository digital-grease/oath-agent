//! The client's state, and the one function that changes it.
//!
//! Everything the client shows is a function of this state, and the state
//! a function of what reached it: what the session loop showed
//! ([`Shown`]), the terminal's keys, mouse, pastes and resizes, and a tick.
//! [`ClientState::update`] takes one of them and says what the loop must do
//! outside the state ([`Effect`]); nothing in it reads the terminal, the clock
//! or the host, so a screen is reproduced by replaying what made it.
//!
//! A key reaches it through the one table of keys ([`super::keys`]): the
//! input box's editing (its buffer, [`super::input::InputBox`]), the
//! history walked and searched, the help, Ctrl-C and Ctrl-Z, and
//! the transcript's selection, search, copy and opening a changed file.
//!
//! Each tool call is one block, folded to a line saying what it does and
//! what it came to until it is opened ([`Fold`], after a first real task's
//! output scrolled past too fast to read): Enter or Space on it selected, or a
//! click on its line, opens or closes it, and Ctrl-O opens or closes every
//! call. A search finds what a folded call holds, and opens it to show the
//! match.

use std::cell::RefCell;

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use oath_core::ids::{SessionId, short_form};
use oath_protocol::dto::{ApprovalAnswer, SessionSnapshot};
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;
use unicode_width::UnicodeWidthChar as _;

use super::input::InputBox;
use super::keys::{Action, Chord, Dispatched, Place};
use super::layout::{Areas, areas_with};
use super::markdown::{Hang, StyleSpan};
use crate::theme::Element;

/// What the session loop showed: what the line shell would print, kept as
/// what it is so the client can draw it as a block of its own.
#[derive(Debug, Clone)]
pub enum Shown {
    /// A line of the shell's own words: a notice, a refusal, a listing's
    /// line, a recap's line.
    Line(String),
    /// Why the session loop ended, where the host ended it: shown as a
    /// line, and printed as the client leaves even where its transcript is
    /// not.
    Ended(String),
    /// The session as it is on attach, its lines as the line shell prints
    /// them.
    Snapshot {
        /// [`crate::Renderer::snapshot`]'s lines.
        lines: Vec<String>,
        /// The snapshot itself, for what the client knows of the session.
        snapshot: Box<SessionSnapshot>,
    },
    /// One event frame, described by [`crate::render::describe`].
    Frame(Box<EventFrame>),
    /// Lines a command asked to see apart from the transcript, under a
    /// title: `:status`, `:usage`, `:context`, an approval whole.
    Overlay {
        /// What they are.
        title: String,
        /// The lines.
        lines: Vec<String>,
    },
    /// What a program an agent keeps running prints: a view of it opened, or more for the one
    /// that is.
    Followed(Box<crate::kept::Followed>),
    /// The session wants its person, live: a question arrived, or a turn
    /// of its root agent ended.
    Wanted(crate::render::Wanted),
    /// The model the session's route holds and the reasoning level its
    /// turns prefer, read again as they may have changed, for the header
    /// and the status bar.
    Heading {
        /// The route's model, by its configured name; none before a route.
        model: Option<String>,
        /// The level, in its word.
        reasoning: Option<String>,
    },
    /// A command's options to pick from, the session loop's: `:pin`'s
    /// models.
    Choose(crate::render::Choices),
    /// A file the person gives needs a word of theirs, which the input box takes: its
    /// password, hidden, or a yes.
    Asks {
        /// Whether what they type is not to be seen.
        hidden: bool,
    },
    /// What was asked was answered.
    AskedNoMore,
    /// The files that go with the person's next message, by name.
    WithNext(Vec<String>),
    /// A message that was not sent, since a file it was to go with was not attached.
    Unsent(String),
}

/// What one transcript message is, which decides how it is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The person's prompt.
    Prompt,
    /// The agent's answer, complete.
    Answer,
    /// The agent's answer as it streams, until its call completes.
    Streaming,
    /// What the agent writes for the person as it works, apart from its
    /// answer.
    Progress,
    /// The agent's reasoning, as its provider or its server gives it: shown by
    /// this client while it is open, and recorded nowhere.
    Thinking,
    /// A tool call and what it came to.
    Tool,
    /// A turn's end, or its waiting.
    Turn,
    /// A turn's end that did not complete its work: failed, blocked, out
    /// of budget or interrupted, drawn as an error.
    Failure,
    /// Any other frame the session showed.
    Event,
    /// The shell's own words.
    Note,
    /// The session as it was on attach.
    Snapshot,
    /// The theme's welcome banner, at the transcript's top when the client
    /// opens: never selected, searched, copied or printed on exit.
    Banner,
}

/// One message of the transcript: a block of lines.
#[derive(Debug)]
pub struct Message {
    /// What it is.
    pub kind: Kind,
    /// Its text as drawn: every character no person can see written as its
    /// escape, line breaks kept and tabs made spaces. A tool call's is its
    /// head and all it came to, folded or not, so a search and a copy reach
    /// the whole.
    pub text: String,
    /// The model call an arriving block's text is from.
    pub(super) invocation: Option<String>,
    /// Whether more of it may arrive.
    pub(super) arriving: bool,
    /// How much of it a call that was cut off had written, where another goes
    /// on with it: what stays where that one fails.
    pub(super) held: Option<usize>,
    /// Whether it is to go: what a call that failed had written at once, and an
    /// answer's as it streamed when the next thing is shown.
    pub(super) settled: bool,
    /// How a model's reasoning is folded; `None` for any other message.
    pub(super) thought: Option<super::thinking::Thought>,
    /// What it is once its agent has read it: words said to a turn at work,
    /// marked until then.
    pub(super) unread: Option<String>,
    /// What these words are named by, for them to be told apart as they are taken back.
    said: Option<String>,
    /// The file a tool call changed, and its first changed line, which
    /// `o` opens.
    pub change: Option<Change>,
    /// A tool call's operation, and its block: `None` for any other
    /// message.
    pub fold: Option<Fold>,
    /// How many characters of its text are the theme's mark before a
    /// prompt or an answer, which a copy leaves out; `None` before the theme
    /// marked it.
    pub(crate) mark: Option<usize>,
    /// The theme's label drawn on a line above it: an answer's.
    pub(crate) label: Option<String>,
    /// The runs of its lines drawn in an element of their own: an answer's
    /// Markdown, a prompt's mark, a call's mark and what it acted on.
    pub(crate) spans: Vec<StyleSpan>,
    /// How its wrapped lines hang: a list's item and a block of code keep
    /// beside their marker and gutter.
    pub(crate) hangs: Vec<Hang>,
    /// An answer's Markdown as the model wrote it, which its text draws and
    /// a copy takes.
    pub(crate) source: Option<String>,
    /// Its rows at the width they were last wrapped to.
    rows: RefCell<Option<(usize, Vec<Row>)>>,
}

/// The line a label's row stands for: none of the message's own, so a
/// search never matches it and a view kept on a row never mistakes it for
/// the line beneath.
pub const LABEL_LINE: usize = usize::MAX;

/// The line the blank row before a message stands for, apart from its
/// group's ([`gap`]): none of the message's own.
pub const GAP_LINE: usize = usize::MAX - 1;

/// Whether a blank row stands between a message of kind `before` and one
/// of `kind`: before a prompt, an answer and a turn's end, and before the
/// first of a run of calls, so an exchange reads as its parts; never
/// before a note or an event, which belong to what they follow.
#[must_use]
pub const fn gap(before: Kind, kind: Kind) -> bool {
    match kind {
        Kind::Prompt | Kind::Answer | Kind::Streaming | Kind::Turn | Kind::Failure => true,
        // What the agent says as it works stands with the calls it speaks of.
        Kind::Progress | Kind::Thinking => !matches!(before, Kind::Progress | Kind::Thinking),
        Kind::Tool => !matches!(before, Kind::Tool | Kind::Progress | Kind::Thinking),
        Kind::Snapshot => matches!(before, Kind::Banner),
        Kind::Note | Kind::Event | Kind::Banner => false,
    }
}

/// A tool call's block: its head, what the call does and what it came to,
/// and beneath it, while open, the whole of what it returned.
///
/// ```text
///   ▸ ran cargo test: cargo exited 101; 0 bytes stdout, 2104 bytes stderr (14 lines)
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fold {
    /// The operation the call is, which its end names.
    pub operation: String,
    /// The tool it calls, which says how its outcome reads.
    pub tool: String,
    /// What it does ([`crate::render::call_summary`]).
    pub summary: String,
    /// What it came to, once it ended ([`crate::render::call_outcome`]).
    pub outcome: Option<crate::render::CallOutcome>,
    /// What it printed last, while it runs.
    pub printing: String,
    /// Whether its block is open.
    pub open: bool,
}

/// How many of the last lines a running command printed are shown beneath it while its block is folded, and how many rows
/// they take at the most.
///
/// **Provisional**: enough to see how far it is.
const PRINTING_LINES: usize = 5;

impl Fold {
    /// The lines shown beneath its head: of what it came to, and until then of the last it printed.
    fn beneath(&self) -> Vec<&str> {
        match &self.outcome {
            Some(outcome) => outcome.body.lines().collect(),
            None => {
                let lines: Vec<&str> = self.printing.lines().collect();
                let from = lines.len().saturating_sub(PRINTING_LINES);
                lines[if self.open { 0 } else { from }..].to_vec()
            }
        }
    }

    /// Whether it runs, and has printed something.
    const fn is_printing(&self) -> bool {
        self.outcome.is_none() && !self.printing.is_empty()
    }

    /// Its text: the head, the theme's mark saying how the call ended,
    /// what it does and, after a dot, what it came to in a few words; and
    /// beneath it while open every line of what it came to, indented, the
    /// theme's rail standing in the indent.
    ///
    /// ```text
    ///   ✓ read src/calc.py · 6 lines
    ///   ✗ ran cargo test · exit 101 · 14 lines
    /// ```
    #[must_use]
    pub fn text(&self, marks: &crate::theme::Marks) -> String {
        let (head, _) = self.head(marks);
        let mut text = head;
        let indent = if marks.rail.is_empty() {
            "      ".to_owned()
        } else {
            format!("    {} ", marks.rail)
        };
        for line in self.beneath() {
            text.push('\n');
            text.push_str(&indent);
            text.push_str(line);
        }
        text
    }

    /// Its head, and the runs of it drawn in an element of their own: its
    /// mark, what it acted on, and what it failed with.
    fn head(&self, marks: &crate::theme::Marks) -> (String, Vec<StyleSpan>) {
        let brief = self
            .outcome
            .as_ref()
            .map(|outcome| crate::render::call_brief(&self.tool, outcome));
        let failed = brief.as_ref().is_some_and(|brief| brief.failed);
        let (mark, mark_element) = match &self.outcome {
            None => (&marks.call_running, Element::Tool),
            Some(_) if failed => (&marks.call_failed, Element::ToolFailed),
            Some(_) => (&marks.call_done, Element::ToolDone),
        };
        let mut spans = Vec::new();
        let mut text = String::from("  ");
        let mut at = 2;
        let mut run = |text: &mut String, piece: &str, element: Option<Element>| {
            let start = at;
            text.push_str(piece);
            at += piece.chars().count();
            if let Some(element) = element
                && at > start
            {
                spans.push(StyleSpan {
                    line: 0,
                    start,
                    end: at,
                    element,
                });
            }
        };
        if !mark.is_empty() {
            run(&mut text, mark, Some(mark_element));
            run(&mut text, " ", None);
        }
        // What the call acted on, after the verb that says what it did and
        // the word that joins them: `searched for`, `delegated to`.
        match verb_and_target(&self.summary) {
            Some((verb, target)) => {
                run(&mut text, verb, None);
                run(&mut text, " ", None);
                run(&mut text, target, Some(Element::ToolTarget));
            }
            None => run(&mut text, &self.summary, None),
        }
        if let Some(brief) = brief {
            for (words, failure) in brief.parts {
                run(&mut text, " · ", None);
                run(&mut text, &words, failure.then_some(Element::ToolFailed));
            }
        }
        (text, spans)
    }

    /// What a copy of it takes: what it does and what it came to, then the
    /// whole of it, without its arrow or indent.
    #[must_use]
    pub fn copied(&self) -> String {
        match &self.outcome {
            None => format!("{}: running", self.summary),
            Some(outcome) if outcome.body.is_empty() => {
                format!("{}: {}", self.summary, outcome.head)
            }
            Some(outcome) => format!("{}:\n{}", self.summary, outcome.body),
        }
    }

    /// Whether it ended failed, cancelled or with its outcome unknown, or
    /// as a command that exited other than 0.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.outcome
            .as_ref()
            .is_some_and(|outcome| crate::render::call_brief(&self.tool, outcome).failed)
    }
}

/// One row of the transcript as drawn: a wrapped piece of one line of a
/// message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The message it belongs to.
    pub message: usize,
    /// Which of the message's lines.
    pub line: usize,
    /// The character in that line the row starts at.
    pub start: usize,
    /// The row's text.
    pub text: String,
    /// What it begins with before its text, where its line hangs: none of
    /// the message's text, so a search and a copy never reach it.
    pub pad: String,
}

impl Message {
    pub(crate) fn new(kind: Kind, text: &str) -> Self {
        Self {
            kind,
            text: drawable(text),
            invocation: None,
            arriving: false,
            held: None,
            settled: false,
            thought: None,
            unread: None,
            said: None,
            change: None,
            fold: None,
            mark: None,
            label: None,
            spans: Vec::new(),
            hangs: Vec::new(),
            source: None,
            rows: RefCell::new(None),
        }
    }

    /// A tool call's block, `open` or folded, its marks `marks`'.
    fn call(fold: Fold, change: Option<Change>, marks: &crate::theme::Marks) -> Self {
        let mut message = Self::new(Kind::Tool, "");
        message.fold = Some(fold);
        message.change = change;
        message.refold(marks);
        message
    }

    /// Its text again from its block, and its rows wrapped again, after
    /// the block or the theme's marks changed.
    pub(crate) fn refold(&mut self, marks: &crate::theme::Marks) {
        if let Some(fold) = &self.fold {
            self.text = drawable(&fold.text(marks));
            self.spans = fold.head(marks).1;
        }
        self.unwrap_rows();
    }

    /// Its text drawn again from its Markdown, behind `mark`: an answer's,
    /// or one still arriving.
    pub(crate) fn render(&mut self, mark: &str) {
        let source = self.source.clone().unwrap_or_default();
        let drawn = super::markdown::render(&source);
        let mark = drawable(mark);
        let width = mark.chars().count();
        self.text = format!("{mark}{}", drawn.text);
        self.spans = drawn
            .spans
            .into_iter()
            .map(|span| {
                if span.line == 0 {
                    StyleSpan {
                        start: span.start + width,
                        end: span.end + width,
                        ..span
                    }
                } else {
                    span
                }
            })
            .collect();
        self.hangs = drawn.hangs;
        self.mark = Some(width);
        self.unwrap_rows();
    }

    /// The element its character `at` of line `line` is drawn in, where a
    /// run says one: the narrowest run holding it, so code within strong
    /// words is drawn as code.
    #[must_use]
    pub fn element_at(&self, line: usize, at: usize) -> Option<Element> {
        self.spans
            .iter()
            .filter(|span| span.line == line && span.start <= at && at < span.end)
            .min_by_key(|span| span.end - span.start)
            .map(|span| span.element)
    }

    /// What line `line`'s rows after its first begin with, and its element.
    #[must_use]
    pub fn hang(&self, line: usize) -> Option<&Hang> {
        self.hangs.iter().find(|hang| hang.line == line)
    }

    /// Whether only its first line is drawn: a call's or a thought's, folded.
    pub(super) fn folded(&self) -> bool {
        // One that runs shows the last it printed, whether or not it is open.
        (self.fold.as_ref()).is_some_and(|fold| !fold.open && !fold.is_printing())
            || self
                .thought
                .as_ref()
                .is_some_and(super::thinking::Thought::folded)
    }

    /// Its rows to be wrapped again at the next draw.
    pub(crate) fn unwrap_rows(&self) {
        *self.rows.borrow_mut() = None;
    }

    /// What a copy of it takes: a tool call's whole, without its arrow;
    /// any other message's text.
    #[must_use]
    pub fn copied(&self) -> String {
        if let Some(source) = &self.source {
            // An answer as the model wrote it, its Markdown kept.
            return source.clone();
        }
        self.fold.as_ref().map_or_else(
            || self.text.chars().skip(self.mark.unwrap_or(0)).collect(),
            |fold| drawable(&fold.copied()),
        )
    }

    /// The message's rows at `width`, as wrapped once and kept: a folded
    /// call's head alone.
    pub(super) fn rows(&self, index: usize, width: usize) -> Vec<Row> {
        let mut kept = self.rows.borrow_mut();
        if let Some((at, rows)) = kept.as_ref()
            && *at == width
        {
            return rows.clone();
        }
        let folded = self.folded();
        let mut rows = Vec::new();
        if self.kind == Kind::Banner {
            // Drawn whole or not at all, never cut.
            let lines: Vec<&str> = self
                .text
                .split('\n')
                .filter(|_| !self.text.is_empty())
                .collect();
            if lines
                .iter()
                .all(|line| unicode_width::UnicodeWidthStr::width(*line) <= width)
            {
                rows.extend(lines.into_iter().enumerate().map(|(line, text)| Row {
                    message: index,
                    line,
                    start: 0,
                    text: text.to_owned(),
                    pad: String::new(),
                }));
            }
            *kept = Some((width, rows.clone()));
            return rows;
        }
        if let Some(label) = &self.label {
            rows.push(Row {
                message: index,
                line: LABEL_LINE,
                start: 0,
                text: wrap(label, width)
                    .into_iter()
                    .next()
                    .map(|(_, text)| text)
                    .unwrap_or_default(),
                pad: String::new(),
            });
        }
        for (line, text) in self.text.split('\n').enumerate() {
            if folded && line > 0 {
                break;
            }
            let pad = self.hang(line).map(|hang| hang.pad.clone());
            for (start, piece, pad) in wrap_hanging(text, width, pad.as_deref()) {
                rows.push(Row {
                    message: index,
                    line,
                    start,
                    text: piece,
                    pad,
                });
            }
        }
        // What a command prints takes no more of the screen than it is given, however long its lines are.
        if (self.fold.as_ref()).is_some_and(|fold| !fold.open && fold.is_printing()) {
            let head = rows.iter().take_while(|row| row.line != 1).count();
            let printed = rows.len() - head;
            rows.drain(head..head + printed.saturating_sub(PRINTING_LINES));
        }
        *kept = Some((width, rows.clone()));
        rows
    }
}

/// `text` as the client draws it: every character no person can see,
/// a terminal's escape among them, written as its escape, as the line
/// shell prints it, so nothing the host relays from a model, a tool or a server
/// reaches the terminal as a control; its line breaks kept and its tabs four
/// spaces.
#[must_use]
pub fn drawable(text: &str) -> String {
    oath_core::text::reveal_keeping_lines(text).replace('\t', "    ")
}

/// `line` wrapped to rows of at most `width` columns, each with the
/// character it starts at: broken after a space where one falls in the
/// row, else at the width; a character wider than the row on a row of its
/// own.
#[must_use]
pub fn wrap(line: &str, width: usize) -> Vec<(usize, String)> {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() || width == 0 {
        return vec![(0, String::new())];
    }
    let mut rows = Vec::new();
    let mut start = 0;
    while start < chars.len() {
        let mut used = 0;
        let mut end = start;
        let mut after_space = None;
        while end < chars.len() {
            let columns = chars[end].width().unwrap_or(0);
            if used + columns > width && end > start {
                break;
            }
            used += columns;
            if chars[end] == ' ' {
                after_space = Some(end + 1);
            }
            end += 1;
        }
        if end < chars.len()
            && let Some(after) = after_space
            && after > start
        {
            end = after;
        }
        rows.push((start, chars[start..end].iter().collect()));
        start = end;
    }
    rows
}

/// A call's summary as the verb that says what it did, with the word that
/// joins it to what it acted on, and what it acted on: `searched for` and
/// `"def add"`; `None` for a summary of one word.
fn verb_and_target(summary: &str) -> Option<(&str, &str)> {
    let (verb, rest) = summary.split_once(' ')?;
    let joined = ["for ", "to ", "on ", "in "]
        .iter()
        .find_map(|join| rest.strip_prefix(join).map(|target| (join.len(), target)));
    Some(match joined {
        Some((join, target)) if !target.is_empty() => {
            (&summary[..verb.len() + 1 + join - 1], target)
        }
        _ => (verb, rest),
    })
}

/// Whether a snapshot's `line` says what the client says elsewhere: the
/// session's identity, its task's identity and objective, a status of
/// active, the replay's cursor and the session's usage, which the status
/// bar and the prompt above already say.
fn said_elsewhere(line: &str) -> bool {
    [
        "session   ",
        "task      ",
        "objective ",
        "cursor    ",
        "usage     ",
    ]
    .iter()
    .any(|lead| line.starts_with(lead))
        || line == "status    Active"
}

/// `line` wrapped as [`wrap`] wraps it, its rows after the first behind
/// `pad` and narrower by its width, so a wrapped item or line of code
/// stays beside its marker or gutter; each row with the character it
/// starts at and what it begins with.
#[must_use]
pub fn wrap_hanging(line: &str, width: usize, pad: Option<&str>) -> Vec<(usize, String, String)> {
    let pad = pad.unwrap_or_default();
    let pad_width = unicode_width::UnicodeWidthStr::width(pad);
    let mut rows: Vec<(usize, String, String)> = Vec::new();
    let mut pieces = wrap(line, width).into_iter();
    let Some((_, first)) = pieces.next() else {
        return rows;
    };
    let rest_from = first.chars().count();
    rows.push((0, first, String::new()));
    if pieces.next().is_none() {
        return rows;
    }
    let rest: String = line.chars().skip(rest_from).collect();
    let narrower = width.saturating_sub(pad_width).max(1);
    for (start, piece) in wrap(&rest, if pad_width < width { narrower } else { width }) {
        rows.push((
            rest_from + start,
            piece,
            if pad_width < width {
                pad.to_owned()
            } else {
                String::new()
            },
        ));
    }
    rows
}

/// Where the keys go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    /// The input box: keys type a prompt.
    Input,
    /// The transcript: keys scroll, select, search and copy.
    Transcript,
    /// The questions panel, where it stands beside the transcript.
    Panel,
}

/// A search of the transcript.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Search {
    /// What is searched for.
    pub query: String,
    /// Whether the person is still typing it.
    pub typing: bool,
    /// Every match, in the transcript's order.
    pub matches: Vec<Match>,
    /// The match shown, an index into [`Self::matches`].
    pub current: Option<usize>,
}

/// One match of a search: characters of one line of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    /// The message.
    pub message: usize,
    /// The line of it.
    pub line: usize,
    /// The first character matched.
    pub start: usize,
    /// How many characters.
    pub len: usize,
}

/// Files a paste named, which Tab attaches: nothing in them was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// What was pasted, still in the input box; nothing for the clipboard's picture.
    pub written: String,
    /// What they are, as the offer says it.
    pub what: String,
}

/// A word the input box takes for a file the person gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// Whether what is typed is not to be seen.
    pub hidden: bool,
    /// The message the box held, put back once it is answered.
    before: String,
}

/// What the loop does outside the state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Hand the session loop a line the person sent: a prompt or a
    /// command.
    Send(String),
    /// Copy text to the terminal's clipboard by its escape (OSC 52).
    Copy(String),
    /// Write text to a file of the person's own and name it (`:copy
    /// file`).
    CopyToFile(String),
    /// Keep a prompt or command the person sent in the history file.
    Remember(String),
    /// Empty the history file (`:history clear`).
    ForgetHistory,
    /// Compose a prompt in the person's editor, on a file holding this
    /// text (`:edit`, Ctrl-X Ctrl-E).
    Compose(String),
    /// Open a file the session changed in the person's editor, at a line
    /// (`o`, `:open`).
    Open {
        /// The session's folder, which the path must resolve within.
        folder: Option<String>,
        /// The path, as the tool call named it in the folder.
        path: String,
        /// The line.
        line: u32,
    },
    /// Leave the screen and suspend (Ctrl-Z).
    Suspend,
    /// Ring the terminal's bell.
    Bell,
    /// See whether what was pasted names files that are there, to offer to attach them.
    Offer(String),
    /// Read every theme again (`:theme reload`): the command line's
    /// reading, which the loop runs and answers with [`Input::Themes`].
    ReloadThemes,
}

/// A file a tool call changed: its path in the session's folder and its
/// first changed line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The path, as the call named it.
    pub path: String,
    /// The first line it changed, 1 for a file made or renamed whole.
    pub line: u32,
}

/// A walk of the history with Up and Down: the entry shown, and what the
/// person was typing before it began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    /// The history entry the buffer shows.
    pub at: usize,
    /// The buffer as it was before the walk.
    pub draft: String,
}

/// A search of the history (Ctrl-R).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recall {
    /// What is searched for.
    pub query: String,
    /// Which match is picked, 0 the newest.
    pub picked: usize,
}

/// How many ticks a second Ctrl-C after a cancel leaves the client in: two
/// seconds at the loop's tick.
pub(crate) const AGAIN_TICKS: u64 = 8;

/// What the client's settings let it do, from `config.toml`'s `[shell]`
/// through the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// Whether it draws in colour: `[shell] color`, and no `NO_COLOR`.
    pub color: bool,
    /// Whether it takes the mouse: `[shell] mouse`.
    pub mouse: bool,
}

/// How many rows the wheel scrolls.
const WHEEL_ROWS: usize = 3;

/// How many ticks a notice in the status bar stays: five seconds at the
/// loop's tick.
pub(crate) const NOTICE_TICKS: u64 = 20;

/// The client's state.
#[derive(Debug)]
pub struct ClientState {
    /// The transcript: everything the client has shown since it opened,
    /// the recap first.
    pub messages: Vec<Message>,
    /// Rows the view stands above the transcript's end; 0 follows it.
    pub offset: usize,
    /// Messages arrived while the view stood above the end.
    pub new_below: usize,
    /// The message selected, with the transcript focused.
    pub selected: Option<usize>,
    /// Where keys go.
    pub focus: Focus,
    /// The prompt being typed, in the input box.
    pub input: InputBox,
    /// The prompts and commands sent, oldest first, the latest
    /// [`Self::history_limit`] of them.
    pub history: Vec<String>,
    /// How many the history keeps; 0 keeps none.
    pub history_limit: usize,
    /// A walk of the history with Up and Down.
    pub walk: Option<Walk>,
    /// A search of the history, open.
    pub recall: Option<Recall>,
    /// A command's options open to pick.
    pub picker: Option<super::picker::Picker>,
    /// The keys' overlay, open, and how far it is scrolled.
    pub help: Option<usize>,
    /// The first chord of a sequence the last key began (Ctrl-X).
    pub pending: Option<Chord>,
    /// Whether a turn of the session is running, as the frames say.
    pub turn_running: bool,
    /// The tick a Ctrl-C on an empty prompt was pressed at, cancelling a
    /// running turn or with none: a second within two seconds, no other key
    /// between, leaves the client (Ctrl-C twice the one way out by a key).
    pub leave_armed_at: Option<u64>,
    /// The tick a cancel of the running turn was asked at, by Ctrl-C or a
    /// typed `:cancel`: the status bar's "cancelling" until the turn ends.
    /// Apart from [`Self::leave_armed_at`], so a Ctrl-C after a typed `:cancel`
    /// cancels rather than leaves.
    pub cancel_asked_at: Option<u64>,
    /// The files the latest turn changed, in the order they were first
    /// changed, for `:changes` and `:open <n>`.
    pub changes: Vec<Change>,
    /// The changes the turn's tool calls asked for, by their operation.
    requested: Vec<(String, Change)>,
    /// A search of the transcript, open or kept.
    pub search: Option<Search>,
    /// A notice in the status bar and the tick it goes at: a copy, a
    /// file written.
    pub notice: Option<(String, u64)>,
    /// The terminal's size, columns and rows.
    pub size: (u16, u16),
    /// The session attached, once a snapshot named it.
    pub session: Option<SessionId>,
    /// Why the session loop ended, where the host ended it: printed as the
    /// client leaves whatever `print_on_exit` says.
    pub ended: Option<String>,
    /// Its folder.
    pub folder: Option<String>,
    /// The person's home, so the header names a folder under it behind
    /// `~`; given as the client opens, since the state reads nothing of the
    /// host.
    pub home: Option<String>,
    /// The reasoning level the session's turns prefer, in its word, for the
    /// header: from the snapshot, and again as it changes.
    pub reasoning: Option<String>,
    /// What the settings let it do.
    pub look: Look,
    /// Ticks since the client opened.
    pub ticks: u64,
    /// The questions the session waits on its person for.
    pub questions: crate::questions::Questions,
    /// The panel that lists them, and what is selected in it.
    pub panel: super::panel::Panel,
    /// The agent's question the input box answers, once the person chose
    /// it in the panel; `None` while the box holds a prompt.
    pub answering: Option<oath_core::ids::PersonQuestionId>,
    /// The files that go with the next message, by name.
    pub with_next: Vec<String>,
    /// What the input box takes for a file, in place of a message.
    pub asked: Option<Asked>,
    /// Files a paste named, for Tab to attach.
    pub offer: Option<Offer>,
    /// A prompt typed while a question waited, held rather than sent
    /// where the host would take it for an answer.
    pub held: Option<String>,
    /// Whether a turn ended since the prompt was held, which, once nothing
    /// waits, sends it.
    pub turn_ended_since_held: bool,
    /// An overlay a command opened.
    pub overlay: Option<super::panel::Overlay>,
    /// What the status bar and the title say beyond the rest.
    pub status: super::status::Status,
    /// Whether a tool call's block arrives open: Ctrl-O's choice, folded
    /// until the person makes it.
    pub calls_open: bool,
    /// The theme it draws in, at the depth it draws at.
    pub theme: crate::theme::Active,
    /// What it knows of themes: every one the command line read, the
    /// depth, and where the one in use was chosen.
    pub themes: super::themed::Themes,
}

impl ClientState {
    /// A client of `size` with nothing shown, in the built-in default
    /// theme, coloured as `look` says.
    #[must_use]
    pub fn new(size: (u16, u16), look: Look) -> Self {
        let theme = crate::theme::Active::built_in(look.color);
        let themes = super::themed::Themes::built_in(look.color);
        Self {
            messages: Vec::new(),
            offset: 0,
            new_below: 0,
            selected: None,
            focus: Focus::Input,
            input: InputBox::new(),
            history: Vec::new(),
            history_limit: 0,
            walk: None,
            recall: None,
            picker: None,
            help: None,
            pending: None,
            turn_running: false,
            leave_armed_at: None,
            cancel_asked_at: None,
            changes: Vec::new(),
            requested: Vec::new(),
            search: None,
            notice: None,
            size,
            session: None,
            ended: None,
            folder: None,
            home: None,
            reasoning: None,
            look,
            ticks: 0,
            questions: crate::questions::Questions { items: Vec::new() },
            panel: super::panel::Panel {
                open: false,
                selected: 0,
                answer: None,
                confirm: None,
            },
            answering: None,
            with_next: Vec::new(),
            asked: None,
            offer: None,
            held: None,
            turn_ended_since_held: false,
            overlay: None,
            status: super::status::Status::new(),
            calls_open: false,
            theme,
            themes,
        }
    }

    /// The client ringing the terminal's bell when the session wants its
    /// person, as `[notify] bell` says.
    #[must_use]
    pub const fn with_bell(mut self, bell: bool) -> Self {
        self.status.bell = bell;
        self
    }

    /// The client told the folder it opens on, for the header until a
    /// session's snapshot names it.
    #[must_use]
    pub fn with_folder(mut self, folder: Option<String>) -> Self {
        self.folder = folder;
        self
    }

    /// The client told the person's home, for the header's folder.
    #[must_use]
    pub fn with_home(mut self, home: Option<String>) -> Self {
        self.home = home.filter(|home| !home.is_empty() && home != "/");
        self
    }

    /// The header's folder: under the person's home behind `~`, and
    /// revealed, so no control reaches the terminal.
    #[must_use]
    pub fn folder_shown(&self) -> Option<String> {
        let folder = self.folder.as_deref()?;
        let shown = match self.home.as_deref() {
            Some(home) if folder == home => "~".to_owned(),
            Some(home) => folder
                .strip_prefix(home)
                .and_then(|rest| rest.strip_prefix('/'))
                .map_or_else(|| folder.to_owned(), |rest| format!("~/{rest}")),
            None => folder.to_owned(),
        };
        Some(oath_core::text::reveal(&shown).into_owned())
    }

    /// The client given the history the file held, and how many prompts
    /// it keeps.
    #[must_use]
    pub fn with_history(mut self, history: Vec<String>, limit: usize) -> Self {
        self.history = history;
        self.history_limit = limit;
        let kept = self.history.len().saturating_sub(limit);
        self.history.drain(..kept);
        self
    }

    /// Where each part of the screen is at the current size, the input box
    /// as high as its buffer's rows: the questions panel beside the
    /// transcript only while it is shown, its columns the transcript's
    /// while it is folded.
    #[must_use]
    pub fn areas(&self) -> Areas {
        let rows = self
            .input
            .drawn(usize::from(self.size.0.saturating_sub(2)))
            .rows
            .len();
        let mut areas = areas_with(self.size, u16::try_from(rows).unwrap_or(u16::MAX));
        if let Some(panel) = areas.panel
            && !self.panel_shown()
        {
            areas.transcript.width += panel.width;
            areas.panel = None;
        }
        // Folded while a question waits, its line takes the transcript's
        // last row, so no row of the transcript is hidden beneath it.
        if !areas.too_small
            && !self.questions.items.is_empty()
            && !self.panel_shown()
            && areas.transcript.height > 1
        {
            areas.transcript.height -= 1;
        }
        areas
    }

    /// The width the transcript wraps to.
    pub(super) fn width(&self) -> usize {
        usize::from(self.areas().transcript.width).max(1)
    }

    /// Whether a blank row stands before the message at `index` ([`gap`]).
    fn gap_before(&self, index: usize) -> bool {
        index > 0
            && self
                .messages
                .get(index)
                .is_some_and(|message| gap(self.messages[index - 1].kind, message.kind))
    }

    /// The rows of the message at `index` at `width`, the blank row before
    /// it among them.
    fn message_rows(&self, index: usize, width: usize) -> Vec<Row> {
        let mut rows = Vec::new();
        if self.gap_before(index) {
            rows.push(Row {
                message: index,
                line: GAP_LINE,
                start: 0,
                text: String::new(),
                pad: String::new(),
            });
        }
        rows.extend(self.messages[index].rows(index, width));
        rows
    }

    /// Every row of the transcript at `width`.
    #[must_use]
    pub fn rows(&self, width: usize) -> Vec<Row> {
        (0..self.messages.len())
            .flat_map(|index| self.message_rows(index, width))
            .collect()
    }

    fn total_rows(&self) -> usize {
        let width = self.width();
        (0..self.messages.len())
            .map(|index| {
                self.messages[index].rows(index, width).len() + usize::from(self.gap_before(index))
            })
            .sum()
    }

    /// The transcript's height in rows.
    fn height(&self) -> usize {
        usize::from(self.areas().transcript.height)
    }

    /// The first row the view shows.
    pub(super) fn top(&self) -> usize {
        self.total_rows()
            .saturating_sub(self.height() + self.offset)
    }

    /// The first row of the message at `index`, the blank row before it
    /// among its own.
    pub(super) fn row_start(&self, index: usize) -> usize {
        let width = self.width();
        (0..index)
            .map(|at| self.messages[at].rows(at, width).len() + usize::from(self.gap_before(at)))
            .sum()
    }

    /// The most the view can stand above the end.
    pub(super) fn max_offset(&self) -> usize {
        self.total_rows().saturating_sub(self.height())
    }

    /// The short id and folder the status bar names.
    #[must_use]
    pub fn session_label(&self) -> Option<String> {
        self.session
            .map(|session| format!("…{}", short_form(&session)))
    }

    /// One input: what it changes, and what the loop must do.
    pub fn update(&mut self, input: Input) -> Vec<Effect> {
        match input {
            // Marked until the next key, and rung where the person asked.
            Input::Shown(Shown::Wanted(why)) => {
                if why == crate::render::Wanted::TurnEnded {
                    self.status.finished = true;
                }
                if self.status.bell {
                    vec![Effect::Bell]
                } else {
                    Vec::new()
                }
            }
            Input::Shown(shown) => {
                self.show(shown);
                self.release_held()
            }
            Input::Terminal(event) => self.terminal(event),
            Input::Tick => {
                self.ticks += 1;
                if let Some((_, until)) = &self.notice
                    && self.ticks >= *until
                {
                    self.notice = None;
                }
                Vec::new()
            }
            Input::Said(notice) => {
                self.say(notice);
                Vec::new()
            }
            Input::Composed(composed) => self.composed(composed),
            Input::Offered(offer) => {
                self.offered(offer);
                Vec::new()
            }
            Input::Themes(catalog) => {
                self.reloaded(catalog);
                Vec::new()
            }
        }
    }

    /// What the person's editor composed: sent once, as Enter sends, or
    /// nothing, the status bar saying why.
    fn composed(&mut self, composed: Result<Option<String>, String>) -> Vec<Effect> {
        match composed {
            // Sent as Enter sends the box, held while a question waits as
            // a prompt typed is.
            Ok(Some(prompt)) => {
                self.input.clear();
                self.walk = None;
                self.submit(prompt)
            }
            Ok(None) => {
                self.input.clear();
                self.say("nothing sent: the composed prompt was empty".to_owned());
                Vec::new()
            }
            Err(why) => {
                self.say(why);
                Vec::new()
            }
        }
    }

    /// `line` kept in the history, in memory and in its file, the latest
    /// [`Self::history_limit`] alone, and none with a limit of 0.
    fn remember(&mut self, line: &str) -> Vec<Effect> {
        if self.history_limit == 0 {
            return Vec::new();
        }
        self.history.push(line.to_owned());
        let over = self.history.len().saturating_sub(self.history_limit);
        self.history.drain(..over);
        vec![Effect::Remember(line.to_owned())]
    }

    /// Put `notice` in the status bar for a while.
    pub(crate) fn say(&mut self, notice: String) {
        // Whatever it quotes, a path a tool call named among it, drawn
        // with nothing a person cannot see.
        let notice = oath_core::text::reveal(&notice).into_owned();
        self.notice = Some((notice, self.ticks + NOTICE_TICKS));
    }

    fn show(&mut self, shown: Shown) {
        match shown {
            Shown::Line(text) => self.push(Message::new(Kind::Note, &text)),
            Shown::Ended(why) => {
                self.push(Message::new(Kind::Note, &why));
                self.ended = Some(why);
            }
            Shown::Snapshot { lines, snapshot } => {
                self.status.snapshot(&snapshot);
                self.reasoning = snapshot
                    .reasoning
                    .as_ref()
                    .map(|reasoning| reasoning.level.word().to_owned());
                self.session = Some(snapshot.session.session_id);
                self.turn_running = snapshot.current_turn_id.is_some();
                self.folder.clone_from(&snapshot.session.workspace);
                self.questions.from_snapshot(&snapshot);
                let waiting = !self.questions.items.is_empty();
                self.questions_changed(waiting);
                // What the session holds that asks for its person, never the
                // line shell's listing of what the status bar already says.
                let kept: Vec<&str> = lines
                    .iter()
                    .map(String::as_str)
                    .filter(|line| !said_elsewhere(line))
                    .collect();
                if !kept.is_empty() {
                    self.push(Message::new(Kind::Snapshot, &kept.join("\n")));
                }
            }
            Shown::Frame(frame) => {
                let arrived = self.questions.frame(&frame);
                self.questions_changed(arrived);
                // A turn's end, its waiting aside, lets a held prompt go
                // once nothing waits.
                if frame.event == PublicEvent::TurnCompleted
                    && self.held.is_some()
                    && frame
                        .data
                        .get("outcome")
                        .and_then(serde_json::Value::as_str)
                        != Some("WAITING")
                {
                    self.turn_ended_since_held = true;
                }
                self.status.frame(&frame, self.ticks);
                self.frame(&frame);
            }
            Shown::Overlay { title, lines } => {
                self.overlay = Some(super::panel::Overlay {
                    title,
                    lines: lines.iter().map(|line| drawable(line)).collect(),
                    top: 0,
                    search: None,
                    follows: None,
                });
            }
            Shown::Followed(more) => self.follow(*more),
            Shown::Wanted(_) => {}
            Shown::Asks { hidden } => {
                self.asked = Some(Asked {
                    hidden,
                    before: self.input.take(),
                });
                self.offer = None;
                self.recall = None;
                self.focus = Focus::Input;
            }
            Shown::AskedNoMore => {
                if let Some(asked) = self.asked.take() {
                    self.input.set(&asked.before);
                }
            }
            Shown::WithNext(files) => self.with_next = files,
            Shown::Unsent(message) => {
                if self.input.is_empty() {
                    self.input.set(&message);
                    self.say(
                        "not sent: a file was not attached; Enter sends it without".to_owned(),
                    );
                } else {
                    self.push(Message::new(
                        Kind::Note,
                        &format!("not sent, since a file was not attached: {message}"),
                    ));
                }
            }
            Shown::Choose(choices) => {
                self.picker = Some(super::picker::Picker::new(
                    choices,
                    super::picker::Preview::None,
                ));
            }
            Shown::Heading { model, reasoning } => {
                if model.is_some() {
                    self.status.route = model;
                }
                self.reasoning = reasoning;
            }
        }
    }

    fn frame(&mut self, frame: &EventFrame) {
        let field = |name: &str| {
            frame
                .data
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        match frame.event {
            // An answer as it streams, a block of its own until its call
            // completes and the message it made arrives.
            PublicEvent::AgentOutputDelta => {
                let text = field("text").unwrap_or_default();
                self.arrives(Kind::Streaming, field("invocation_id"), &text);
                return;
            }
            PublicEvent::AgentThinkingDelta => {
                self.thinks(frame);
                return;
            }
            PublicEvent::OperationOutput => {
                if let (Some(operation), Some(text)) = (field("operation_id"), field("text")) {
                    self.changes_call(&operation, |fold| fold.printing = text);
                }
                return;
            }
            PublicEvent::InferenceInvocationCompleted => self.call_ended(frame),
            PublicEvent::AssistantProgressRecorded => {
                self.progress_recorded(frame);
                return;
            }
            PublicEvent::AssistantMessageCompleted => {
                if let Some(call) = field("progress_of") {
                    self.gives_way(&Some(call));
                } else {
                    self.nothing_more_arrives();
                }
            }
            // A Ctrl-C cancels a running turn; the turn's changed files are its
            // own.
            PublicEvent::TurnMessageHeard => {
                self.have_been_read(None);
                return;
            }
            PublicEvent::TurnMessageWithdrawn => self.have_been_read(field("message").as_deref()),
            PublicEvent::TurnStarted => {
                self.turn_running = true;
                self.have_been_read(None);
                self.changes.clear();
                self.requested.clear();
            }
            PublicEvent::TurnCompleted => {
                self.turn_running = false;
                self.nothing_more_arrives();
            }
            _ => {}
        }
        // A change a tool call asked for, and the file it changed once its
        // operation completed.
        let change = match frame.event {
            PublicEvent::ToolCallRequested => {
                let change =
                    crate::render::changed_file(frame).map(|(path, line)| Change { path, line });
                if let (Some(change), Some(operation)) = (&change, field("operation_id")) {
                    self.requested.push((operation, change.clone()));
                }
                change
            }
            PublicEvent::OperationCompleted => {
                let operation = field("operation_id");
                let change = self
                    .requested
                    .iter()
                    .find(|(asked, _)| Some(asked) == operation.as_ref())
                    .map(|(_, change)| change.clone());
                if let Some(change) = &change {
                    match self
                        .changes
                        .iter_mut()
                        .find(|kept| kept.path == change.path)
                    {
                        Some(kept) => kept.line = change.line,
                        None => self.changes.push(change.clone()),
                    }
                }
                change
            }
            _ => None,
        };
        // A tool call is one block, folded to what it does until opened,
        // and what it came to is said in it, never beneath it. An end whose
        // call this client never showed, one requested before it attached, is
        // shown as it reads.
        if let Some(summary) = crate::render::call_summary(frame)
            && let Some(operation) = field("operation_id")
        {
            let fold = Fold {
                operation,
                tool: field("tool_name").unwrap_or_default(),
                summary,
                outcome: None,
                printing: String::new(),
                open: self.calls_open,
            };
            self.push(Message::call(fold, change, &self.theme.theme().marks));
            return;
        }
        if let Some(outcome) = crate::render::call_outcome(frame)
            && let Some(operation) = field("operation_id")
            && self.ended(&operation, outcome)
        {
            return;
        }
        let kind = match frame.event.as_str() {
            "session.user_message.received" | "turn.message.received" => Kind::Prompt,
            "session.assistant_message.completed" => Kind::Answer,
            "tool.call.requested" | "operation.completed" | "operation.failed" => Kind::Tool,
            name if name.starts_with("turn.") => Kind::Turn,
            _ => Kind::Event,
        };
        // The replay's end is the line shell's to say: the client's
        // transcript reads on without it.
        if frame.event.as_str() == "session.caught_up" {
            return;
        }
        // A frame no words describe is not shown: no raw dotted name
        // reaches the transcript but by `:verbose`. A turn's end is said on one
        // line, its context's fill left to the status bar.
        let words = if frame.event == PublicEvent::TurnCompleted {
            crate::render::turn_end_brief(frame).or_else(|| crate::render::words(frame))
        } else {
            crate::render::words(frame)
        };
        let Some(text) = words else {
            return;
        };
        // A turn that did not complete its work ends as an error block; a
        // refusal is no error.
        let kind = if frame.event == PublicEvent::TurnCompleted
            && matches!(
                frame
                    .data
                    .get("outcome")
                    .and_then(serde_json::Value::as_str),
                Some("FAILED" | "POLICY_BLOCKED" | "BUDGET_EXHAUSTED" | "INTERRUPTED")
            ) {
            Kind::Failure
        } else {
            kind
        };
        let mut message = Message::new(kind, &text);
        message.change = change;
        if let Some(when) = crate::render::said_to_the_turn(frame) {
            message.unread = text
                .strip_suffix(&format!("\n  ({when})"))
                .map(str::to_owned);
            message.said = field("message_id");
        }
        self.push(message);
    }

    /// The agent has what its person said to its turn: those words lose the
    /// mark that said it had not. Those of `one` alone where it is named, which it will not have.
    fn have_been_read(&mut self, one: Option<&str>) {
        let is_it = |message: &Message| {
            message.unread.is_some() && (one.is_none() || message.said.as_deref() == one)
        };
        if !self.messages.iter().any(is_it) {
            return;
        }
        self.keep_view(|state| {
            for index in 0..state.messages.len() {
                if is_it(&state.messages[index])
                    && let Some(words) = state.messages[index].unread.take()
                {
                    let mut read = Message::new(Kind::Prompt, &words);
                    state.decorate(&mut read);
                    state.messages[index] = read;
                }
            }
        });
        self.research();
    }

    /// The call `operation` ended, as `outcome` says, in its block; `false`
    /// where no block is the call's. A view standing above the end stays on
    /// what it showed, as it does while an answer streams.
    fn ended(&mut self, operation: &str, outcome: crate::render::CallOutcome) -> bool {
        self.changes_call(operation, |fold| {
            fold.outcome = Some(outcome);
            fold.printing.clear();
        })
    }

    /// Make `change` in the block of the call `operation`; `false` where no block is the call's. A view standing
    /// above the end stays on what it showed.
    fn changes_call(&mut self, operation: &str, change: impl FnOnce(&mut Fold)) -> bool {
        let Some(index) = self.messages.iter().rposition(|message| {
            message
                .fold
                .as_ref()
                .is_some_and(|fold| fold.operation == operation)
        }) else {
            return false;
        };
        let width = self.width();
        let below_top = self.offset > 0 && self.row_start(index) >= self.top();
        let before = self.messages[index].rows(index, width).len();
        let message = &mut self.messages[index];
        if let Some(fold) = &mut message.fold {
            change(fold);
        }
        message.refold(&self.theme.theme().marks);
        let after = self.messages[index].rows(index, width).len();
        if below_top {
            self.offset = (self.offset + after).saturating_sub(before);
        }
        self.offset = self.offset.min(self.max_offset());
        self.research();
        true
    }

    /// `change` made, the view kept on what it showed: the row at its top
    /// stays there, or where that row is folded away, its message's first.
    pub(super) fn keep_view(&mut self, change: impl FnOnce(&mut Self)) {
        let width = self.width();
        let anchor = self
            .rows(width)
            .get(self.top())
            .map(|row| (row.message, row.line, row.start));
        change(self);
        if let Some((message, line, start)) = anchor {
            let rows = self.rows(width);
            let at = rows
                .iter()
                .position(|row| row.message == message && row.line == line && row.start == start)
                .or_else(|| rows.iter().position(|row| row.message == message));
            if let Some(at) = at {
                self.offset = rows.len().saturating_sub(self.height() + at);
            }
        }
        self.offset = self.offset.min(self.max_offset());
        if self.offset == 0 {
            self.new_below = 0;
        }
        self.research();
    }

    /// The tool call at `index` opened, or folded, as `open` says; `false`
    /// for a message that is no call.
    fn set_open(&mut self, index: usize, open: bool) -> bool {
        let Some(message) = self.messages.get_mut(index) else {
            return false;
        };
        if let Some(thought) = &mut message.thought {
            thought.open = open;
            message.redraw_arriving();
            return true;
        }
        let Some(fold) = &mut message.fold else {
            return false;
        };
        if fold.open != open {
            fold.open = open;
            message.refold(&self.theme.theme().marks);
        }
        true
    }

    /// The tool call at `index` opened where it is folded, folded where it
    /// is open, its head kept where it stood.
    pub(crate) fn toggle_call(&mut self, index: usize) -> bool {
        let Some(open) = self.messages.get(index).and_then(|message| {
            let thought = message.thought.as_ref().map(|thought| !thought.open);
            thought.or_else(|| message.fold.as_ref().map(|fold| !fold.open))
        }) else {
            return false;
        };
        self.keep_view(|state| {
            state.set_open(index, open);
        });
        true
    }

    /// Ctrl-O: every tool call opened, or every one folded, and each call
    /// after it arriving the same way.
    fn toggle_calls(&mut self) {
        let open = !self.calls_open;
        self.calls_open = open;
        self.keep_view(|state| {
            for index in 0..state.messages.len() {
                state.set_open(index, open);
            }
        });
        self.say(if open {
            "every tool call opened; Ctrl-O folds them".to_owned()
        } else {
            "every tool call folded; Ctrl-O opens them".to_owned()
        });
    }

    /// Remove the blocks still arriving that `which` names, keeping the selection
    /// and the search on the messages they named.
    pub(super) fn remove_arriving(&mut self, which: impl Fn(&Message) -> bool) {
        let mut index = self.messages.len();
        while index > 0 {
            index -= 1;
            if self.messages[index].arriving && which(&self.messages[index]) {
                let before = self.total_rows();
                let below_top = self.offset > 0 && self.row_start(index) >= self.top();
                self.messages.remove(index);
                for message in &self.messages[index..] {
                    *message.rows.borrow_mut() = None;
                }
                // A view above the end stays on what it showed: rows gone
                // from within or beneath it, the blank rows between groups
                // among them, move its end, not its top.
                let rows = before.saturating_sub(self.total_rows());
                if below_top {
                    self.offset = self.offset.saturating_sub(rows);
                }
                self.selected = match self.selected {
                    Some(selected) if selected == index => None,
                    Some(selected) if selected > index => Some(selected - 1),
                    other => other,
                };
            }
        }
        self.offset = self.offset.min(self.max_offset());
        self.research();
    }

    /// Add a message at the end: the view follows it when it stands at the
    /// end, and otherwise stays where it is, counting it.
    pub(super) fn push(&mut self, mut message: Message) {
        self.remove_arriving(|message| message.settled);
        self.decorate(&mut message);
        let before = self.total_rows();
        self.messages.push(message);
        let rows = self.total_rows().saturating_sub(before);
        if self.offset > 0 {
            self.offset += rows;
            self.new_below += 1;
        }
        self.research();
    }

    /// The search's matches found again, after the transcript changed.
    pub(super) fn research(&mut self) {
        let Some(search) = &self.search else {
            return;
        };
        let query = search.query.clone();
        let current = search.current.and_then(|i| search.matches.get(i).copied());
        let matches = find(&self.messages, &query);
        let current = current
            .and_then(|kept| matches.iter().position(|m| *m == kept))
            .or_else(|| (!matches.is_empty()).then_some(0));
        if let Some(search) = &mut self.search {
            search.matches = matches;
            search.current = current;
        }
    }

    fn terminal(&mut self, event: Event) -> Vec<Effect> {
        match event {
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                // The title's "finished" lasts until the next key.
                self.status.finished = false;
                self.key(key)
            }
            Event::Mouse(mouse) => self.mouse(mouse),
            Event::Paste(text) => {
                match (&mut self.search, self.focus) {
                    (Some(search), _) if search.typing => {
                        search.query.push_str(text.lines().next().unwrap_or(""));
                        self.research();
                    }
                    (_, _) if self.recall.is_some() => {
                        if let Some(recall) = &mut self.recall {
                            recall.query.push_str(text.lines().next().unwrap_or(""));
                            recall.picked = 0;
                        }
                    }
                    // Whole, never sent by its own newlines: the input box
                    // shows its lines, and Enter sends them all.
                    (_, Focus::Input) if self.help.is_none() => {
                        self.input.insert_str(&text);
                        if self.asked.is_some() {
                            return Vec::new();
                        }
                        // A terminal pastes a picture as nothing at all.
                        if text.is_empty() {
                            self.offered(Offer {
                                written: String::new(),
                                what: "the picture on your clipboard".to_owned(),
                            });
                            return Vec::new();
                        }
                        if crate::giving::may_be_files(&text) {
                            return vec![Effect::Offer(text)];
                        }
                    }
                    _ => {}
                }
                Vec::new()
            }
            Event::Resize(columns, rows) => {
                self.size = (columns, rows);
                self.offset = self.offset.min(self.max_offset());
                // A panel folded away takes the focus with it.
                if self.focus == Focus::Panel && self.panel_area().is_none() {
                    self.focus = Focus::Input;
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        // Any key but Ctrl-C between two Ctrl-Cs: the second is a first
        // again, so a Ctrl-C after a new prompt cancels its turn rather than
        // leaving.
        if !(control && key.code == KeyCode::Char('c')) {
            self.leave_armed_at = None;
        }
        // The keys' overlay, while open, takes every key.
        if self.help.is_some() {
            self.help_key(key);
            return Vec::new();
        }
        // So does an overlay a command opened.
        if self.overlay.is_some() {
            self.overlay_key(key);
            return Vec::new();
        }
        // So does a search of the history.
        if self.recall.is_some() {
            self.recall_key(key);
            return Vec::new();
        }
        // And a picker.
        if self.picker.is_some() {
            return self.picker_key(key);
        }
        // A search being typed takes every key.
        if let Some(search) = &mut self.search
            && search.typing
        {
            match key.code {
                KeyCode::Esc => self.search = None,
                KeyCode::Enter => {
                    search.typing = false;
                    self.reveal_match();
                }
                KeyCode::Backspace => {
                    search.query.pop();
                    self.research();
                    self.reveal_match();
                }
                KeyCode::Char(c) if !control => {
                    search.query.push(c);
                    self.research();
                    self.reveal_match();
                }
                _ => {}
            }
            return Vec::new();
        }
        let place = match self.focus {
            Focus::Input => Place::Input,
            Focus::Transcript => Place::Transcript,
            Focus::Panel => Place::Panel,
        };
        // Every binding is the table's.
        match super::keys::dispatch(self.pending.take(), &key, place) {
            Dispatched::Prefix(first) => {
                self.pending = Some(first);
                Vec::new()
            }
            Dispatched::Action(action) => self.act(action),
            // A character typed is the prompt's, Alt or Control with it
            // nothing.
            Dispatched::Unbound => {
                if let KeyCode::Char(c) = key.code
                    && self.focus == Focus::Input
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                {
                    self.input.insert(c);
                }
                Vec::new()
            }
        }
    }

    /// Files a paste named, offered while what was pasted is still there.
    fn offered(&mut self, offer: Offer) {
        if self.asked.is_some() || !self.input.text().contains(&offer.written) {
            return;
        }
        if !self.areas().full {
            self.say(format!("Tab attaches {}", drawable(&offer.what)));
        }
        self.offer = Some(offer);
    }

    /// The word the input box took for a file, sent; nothing where it is left out.
    fn answer_asked(&mut self, left_out: bool) -> Vec<Effect> {
        let Some(asked) = self.asked.take() else {
            return Vec::new();
        };
        let typed = self.input.take();
        self.input.set(&asked.before);
        vec![Effect::Send(if left_out { String::new() } else { typed })]
    }

    /// What a binding's action does.
    fn act(&mut self, action: Action) -> Vec<Effect> {
        if self.focus == Focus::Input {
            // A word for a file is no message: it is kept in no history, and goes to no
            // editor.
            if self.asked.is_some() {
                match action {
                    Action::Send => return self.answer_asked(false),
                    Action::Close | Action::Interrupt => return self.answer_asked(true),
                    Action::Up
                    | Action::Down
                    | Action::HistorySearch
                    | Action::Compose
                    | Action::Newline
                    | Action::Attach => return Vec::new(),
                    _ => {}
                }
            }
            if let Some(offer) = self.offer.take_if(|_| action == Action::FocusNext) {
                self.input.remove(&offer.written);
                let line = format!(":attach {}", offer.written);
                return vec![Effect::Send(line.trim_end().to_owned())];
            }
        }
        match action {
            Action::Attach => return vec![Effect::Send(":attach".to_owned())],
            Action::Help => self.help = Some(0),
            Action::PageUp => self.scroll_up(self.height().saturating_sub(1).max(1)),
            Action::PageDown => self.scroll_down(self.height().saturating_sub(1).max(1)),
            Action::LineUp => self.scroll_up(1),
            Action::LineDown => self.scroll_down(1),
            Action::FocusNext => {
                self.focus = match self.focus {
                    Focus::Input => Focus::Transcript,
                    Focus::Transcript if self.panel_area().is_some() => Focus::Panel,
                    Focus::Transcript | Focus::Panel => Focus::Input,
                };
            }
            Action::FocusBack => {
                self.focus = match self.focus {
                    Focus::Input if self.panel_area().is_some() => Focus::Panel,
                    Focus::Input | Focus::Panel => Focus::Transcript,
                    Focus::Transcript => Focus::Input,
                };
            }
            Action::Close => {
                if self.search.is_some() {
                    self.search = None;
                } else if self.focus == Focus::Panel {
                    self.panel_close();
                } else if self.focus == Focus::Input && self.answering.take().is_some() {
                    self.say("the input box holds a prompt again".to_owned());
                } else {
                    self.focus = Focus::Input;
                }
            }
            Action::Questions => self.open_questions(),
            Action::ToggleCalls => self.toggle_calls(),
            Action::PanelUp => self.panel_move(false),
            Action::PanelDown => self.panel_move(true),
            Action::PanelEnter => return self.panel_enter(),
            Action::AnswerDeny => return self.answer_selected(ApprovalAnswer::Denied),
            Action::AnswerOnce => return self.answer_selected(ApprovalAnswer::AllowedOnce),
            Action::AnswerTask => return self.answer_selected(ApprovalAnswer::AllowedTask),
            Action::AnswerSession => return self.answer_selected(ApprovalAnswer::AllowedSession),
            Action::AnswerPolicy => return self.answer_selected(ApprovalAnswer::AllowedPolicy),
            Action::Interrupt => return self.interrupt(),
            Action::Suspend => return vec![Effect::Suspend],
            Action::Send => return self.enter(),
            Action::Newline => self.input.insert('\n'),
            Action::Left => self.input.left(),
            Action::Right => self.input.right(),
            Action::Up => {
                if !self.input.up() {
                    self.older();
                }
            }
            Action::Down => {
                if !self.input.down() {
                    self.newer();
                }
            }
            Action::LineStart => self.input.line_start(),
            Action::LineEnd => self.input.line_end(),
            Action::WordBack => self.input.word_back(),
            Action::WordForward => self.input.word_forward(),
            Action::DeleteBack => self.input.delete_back(),
            Action::DeleteForward => self.input.delete_forward(),
            Action::DeleteWord => self.input.delete_word(),
            Action::DeleteToStart => self.input.delete_to_start(),
            Action::DeleteToEnd => self.input.delete_to_end(),
            Action::HistorySearch => {
                if self.history.is_empty() {
                    self.say("no prompt sent yet to search".to_owned());
                } else {
                    self.recall = Some(Recall::default());
                }
            }
            Action::Compose => return vec![Effect::Compose(self.input.text())],
            Action::SelectUp
            | Action::SelectDown
            | Action::Top
            | Action::Bottom
            | Action::Search
            | Action::NextMatch
            | Action::PreviousMatch
            | Action::CopySelected
            | Action::CopyAnswer
            | Action::OpenChange
            | Action::ToggleCall => return self.reading(action),
        }
        Vec::new()
    }

    /// Ctrl-C: the prompt cleared; on an empty one a running turn asked to
    /// cancel, as `:cancel` does; and a second within two seconds of a
    /// Ctrl-C on an empty prompt, running or not, the person's "really",
    /// leaving the client as an in-process command's second ends it (Ctrl-D no
    /// longer leaving). The status bar says which.
    fn interrupt(&mut self) -> Vec<Effect> {
        if !self.input.is_empty() {
            self.input.clear();
            self.walk = None;
            self.say(
                "cleared; Ctrl-C on an empty prompt cancels a running turn, and twice leaves"
                    .to_owned(),
            );
            return Vec::new();
        }
        if let Some(at) = self.leave_armed_at
            && self.ticks.saturating_sub(at) <= AGAIN_TICKS
        {
            self.say("leaving; the session goes on".to_owned());
            return vec![Effect::Send(":quit".to_owned())];
        }
        if self.turn_running {
            self.leave_armed_at = Some(self.ticks);
            self.cancel_asked_at = Some(self.ticks);
            self.say(
                "cancelling the turn; Ctrl-C again within two seconds leaves the client".to_owned(),
            );
            return vec![Effect::Send(":cancel".to_owned())];
        }
        self.leave_armed_at = Some(self.ticks);
        self.say("Ctrl-C again within two seconds leaves; the session goes on".to_owned());
        Vec::new()
    }

    /// Enter in the input box: the buffer sent whole, whatever lines it
    /// holds, an empty one nothing; a line ending in a backslash
    /// continued instead; and the client's own commands kept here, never
    /// sent as a prompt.
    fn enter(&mut self) -> Vec<Effect> {
        if self.input.continues() {
            self.input.continue_line();
            return Vec::new();
        }
        let line = self.input.take();
        self.walk = None;
        self.offer = None;
        self.submit(line)
    }

    /// A prompt or command the person gave, from the box or composed in
    /// their editor: the client's own commands kept here, an answer to the
    /// agent's question, a prompt held while a question waits, and
    /// whatever else handed to the session loop.
    fn submit(&mut self, line: String) -> Vec<Effect> {
        self.submit_as(line, true)
    }

    /// `line` handled as typed; `remember`, kept in the history, which a
    /// picker's choice is not.
    fn submit_as(&mut self, line: String, remember: bool) -> Vec<Effect> {
        let said = line.trim();
        if said.is_empty() {
            return Vec::new();
        }
        let mut effects = Vec::new();
        if remember && said != ":history clear" && !crate::kept::types(said) {
            effects.extend(self.remember(&line));
        }
        // A command that takes an option, given none, offers them to pick; the
        // session loop's `:pin` offers its own, from the host.
        if said == ":reasoning" || said == ":effort" {
            self.picker = Some(super::picker::Picker::new(
                self.reasoning_choices(),
                super::picker::Preview::None,
            ));
            return effects;
        }
        if said == ":speed" {
            self.picker = Some(super::picker::Picker::new(
                speed_choices(),
                super::picker::Preview::None,
            ));
            return effects;
        }
        if said == ":open" {
            if self.changes.is_empty() {
                self.say("no file changed in the latest turn; `:open <path>` opens one".to_owned());
            } else {
                self.picker = Some(super::picker::Picker::new(
                    self.change_choices(),
                    super::picker::Preview::None,
                ));
            }
            return effects;
        }
        // A typed `:cancel` shown as Ctrl-C's is, until the turn ends.
        if self.turn_running
            && oath_protocol::client_commands::named(said)
                .is_some_and(|command| command.name == ":cancel")
        {
            self.cancel_asked_at = Some(self.ticks);
        }
        if said == ":copy file" {
            effects.extend(self.copied().map(Effect::CopyToFile));
            return effects;
        }
        if said == ":edit" {
            effects.push(Effect::Compose(String::new()));
            return effects;
        }
        if said == ":help" {
            self.help = Some(0);
            return effects;
        }
        // An answer typed, answered as the panel answers, a standing rule
        // asked again in it.
        if let Some(command) = oath_protocol::client_commands::named(said)
            && command.name == ":a"
        {
            let rest = said[command.name.len()..].trim();
            effects.extend(self.answer_typed(rest));
            return effects;
        }
        if let Some(rest) = said.strip_prefix(":theme")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            effects.extend(self.theme_command(rest.trim()));
            return effects;
        }
        if said == ":drop" {
            match self.held.take() {
                Some(_) => self.say("the held prompt is dropped".to_owned()),
                None => self.say("no prompt is held".to_owned()),
            }
            return effects;
        }
        // A command as the session loop tells one, by the one table: one
        // it names, or `:` and a letter; any other line, `:)` among them,
        // is a prompt.
        let command = oath_protocol::client_commands::named(said)
            .is_some_and(|command| !command.name.starts_with('/'))
            || oath_protocol::client_commands::unknown(said);
        // The input box turned to the agent's question answers it, and
        // only then.
        if !command && let Some(question) = self.answering.take() {
            self.questions.sent_asked(question);
            effects.push(Effect::Send(format!(":answer {question} {line}")));
            return effects;
        }
        // Words typed while the agent's question waits are held, never taken
        // for its answer, and sent once a turn has ended and nothing waits.
        let kept = oath_protocol::client_commands::named(said)
            .is_some_and(|command| command.name == ":next");
        if (!command || kept) && self.questions.waiting() {
            if self.held.is_some() {
                self.input.set(&line);
                self.say(
                    "a prompt is held already: it is sent once the turn ends; `:drop` discards \
                     it"
                    .to_owned(),
                );
            } else {
                self.held = Some(line);
                self.turn_ended_since_held = false;
                self.say(
                    "held until the turn ends: a question waits; `:drop` discards it".to_owned(),
                );
            }
            return effects;
        }
        if said == ":history clear" {
            self.history.clear();
            self.say("the history is empty".to_owned());
            effects.push(Effect::ForgetHistory);
            return effects;
        }
        if said == ":changes" {
            let listing = self.changes_listing();
            self.push(Message::new(Kind::Note, &listing));
            return effects;
        }
        if let Some(rest) = said.strip_prefix(":open")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            match self.open_named(rest.trim()) {
                Ok(open) => effects.push(open),
                Err(why) => self.say(why),
            }
            return effects;
        }
        effects.push(Effect::Send(line));
        effects
    }

    /// What `:reasoning` alone offers: each level, and the host's default,
    /// the level the session's turns prefer now marked.
    fn reasoning_choices(&self) -> crate::render::Choices {
        let level = |label: &str, detail: &str| crate::render::Choice {
            label: label.to_owned(),
            detail: detail.to_owned(),
            line: format!(":reasoning {label}"),
            current: self.reasoning.as_deref() == Some(label),
        };
        crate::render::Choices {
            title: "reasoning".to_owned(),
            items: vec![
                level("off", "no reasoning"),
                level("minimal", "the least a model offers"),
                level("low", ""),
                level("medium", ""),
                level("high", ""),
                level("xhigh", ""),
                level("max", "the most a model offers"),
                crate::render::Choice {
                    label: "default".to_owned(),
                    detail: "the host's own level".to_owned(),
                    line: ":reasoning default".to_owned(),
                    current: false,
                },
            ],
        }
    }

    /// What `:open` alone offers: the latest turn's changed files.
    fn change_choices(&self) -> crate::render::Choices {
        crate::render::Choices {
            title: "changed in the latest turn".to_owned(),
            items: self
                .changes
                .iter()
                .enumerate()
                .map(|(index, change)| crate::render::Choice {
                    label: oath_core::text::reveal(&format!("{}:{}", change.path, change.line))
                        .into_owned(),
                    detail: String::new(),
                    line: format!(":open {}", index + 1),
                    current: false,
                })
                .collect(),
        }
    }

    /// A key while a picker is open: Up, Down, Page Up, Page Down, Home and
    /// End move; what is typed narrows; Enter chooses, handling the
    /// choice's line as typed; Esc closes, a theme previewed put back.
    fn picker_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let page = isize::try_from(self.picker_rows()).unwrap_or(1).max(1);
        let Some(picker) = &mut self.picker else {
            return Vec::new();
        };
        match key.code {
            KeyCode::Esc => {
                self.close_picker();
                return Vec::new();
            }
            KeyCode::Char('g' | 'c') if control => {
                self.close_picker();
                return Vec::new();
            }
            KeyCode::Enter => {
                let line = picker.chosen().map(|choice| choice.line.clone());
                return match line {
                    Some(line) => {
                        self.picker = None;
                        self.submit_as(line, false)
                    }
                    None => Vec::new(),
                };
            }
            KeyCode::Up => picker.moved(-1),
            KeyCode::Down => picker.moved(1),
            KeyCode::PageUp => picker.moved(-page),
            KeyCode::PageDown => picker.moved(page),
            KeyCode::Home => picker.moved(isize::MIN / 2),
            KeyCode::End => picker.moved(isize::MAX / 2),
            KeyCode::Backspace => picker.untyped(),
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                picker.typed(c);
            }
            _ => return Vec::new(),
        }
        self.preview_picked();
        Vec::new()
    }

    /// How many options the picker shows at once.
    #[must_use]
    pub fn picker_rows(&self) -> usize {
        self.picker_area()
            .map_or(1, |area| usize::from(area.height.saturating_sub(2)).max(1))
    }

    /// Where the picker stands: over the transcript's foot, as high as its
    /// options and its border, a dozen at most, and never past the
    /// transcript.
    #[must_use]
    pub fn picker_area(&self) -> Option<ratatui::layout::Rect> {
        let picker = self.picker.as_ref()?;
        let area = self.areas().transcript;
        let wanted = u16::try_from(picker.choices.items.len().clamp(1, 12) + 2).unwrap_or(14);
        let height = wanted.min(area.height);
        (height > 2).then(|| {
            ratatui::layout::Rect::new(area.x, area.y + area.height - height, area.width, height)
        })
    }

    /// The picker's first option shown, by its place among those it shows:
    /// enough that the picked one shows.
    #[must_use]
    pub fn picker_top(&self) -> usize {
        self.picker.as_ref().map_or(0, |picker| {
            picker
                .picked
                .saturating_sub(self.picker_rows().saturating_sub(1))
        })
    }

    /// `:changes`' listing: the latest turn's changed files, numbered for
    /// `:open <n>`.
    fn changes_listing(&self) -> String {
        if self.changes.is_empty() {
            return "(no file changed in the latest turn)".to_owned();
        }
        let mut listing = "changed in the latest turn; `:open <n>` opens one:".to_owned();
        for (index, change) in self.changes.iter().enumerate() {
            listing.push_str(&format!(
                "\n  {}  {}:{}",
                index + 1,
                change.path,
                change.line
            ));
        }
        listing
    }

    /// `:open <path>[:<line>]` or `:open <n>`: the file to open.
    fn open_named(&self, named: &str) -> Result<Effect, String> {
        if named.is_empty() {
            return Err(
                "name a file: `:open <path>[:<line>]`, or `:open <n>` of `:changes`".to_owned(),
            );
        }
        let (path, line) = if named.chars().all(|c| c.is_ascii_digit()) {
            let change = named
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|n| self.changes.get(n))
                .ok_or_else(|| format!("no change {named}: `:changes` lists the latest turn's"))?;
            (change.path.clone(), change.line)
        } else {
            match named.rsplit_once(':') {
                Some((path, line))
                    if !path.is_empty()
                        && !line.is_empty()
                        && line.chars().all(|c| c.is_ascii_digit()) =>
                {
                    (path.to_owned(), line.parse().unwrap_or(1).max(1))
                }
                _ => (named.to_owned(), 1),
            }
        };
        Ok(Effect::Open {
            folder: self.folder.clone(),
            path,
            line,
        })
    }

    /// Up on the input box's first line: the prompt sent before the one
    /// shown, the buffer as it was kept to come back to.
    fn older(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let at = match &self.walk {
            None => {
                self.walk = Some(Walk {
                    at: self.history.len() - 1,
                    draft: self.input.text(),
                });
                self.history.len() - 1
            }
            Some(walk) => walk.at.saturating_sub(1),
        };
        if let Some(walk) = &mut self.walk {
            walk.at = at;
        }
        self.input.set(&self.history[at]);
    }

    /// Down on its last line: the prompt sent after, and after the latest
    /// the buffer as it was.
    fn newer(&mut self) {
        let Some(walk) = &mut self.walk else {
            return;
        };
        if walk.at + 1 < self.history.len() {
            walk.at += 1;
            let at = walk.at;
            self.input.set(&self.history[at]);
        } else {
            let draft = std::mem::take(&mut walk.draft);
            self.walk = None;
            self.input.set(&draft);
        }
    }

    /// The history's entries a search's query finds, newest first, by
    /// their index: ignoring case unless the query holds a capital.
    #[must_use]
    pub fn recalled(&self) -> Vec<usize> {
        let Some(recall) = &self.recall else {
            return Vec::new();
        };
        let exact = recall.query.chars().any(char::is_uppercase);
        let query = if exact {
            recall.query.clone()
        } else {
            recall.query.to_lowercase()
        };
        (0..self.history.len())
            .rev()
            .filter(|at| {
                let entry = &self.history[*at];
                if exact {
                    entry.contains(&query)
                } else {
                    entry.to_lowercase().contains(&query)
                }
            })
            .collect()
    }

    /// A key while the history's search is open.
    fn recall_key(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let found = self.recalled();
        let Some(recall) = &mut self.recall else {
            return;
        };
        match key.code {
            KeyCode::Esc => self.recall = None,
            KeyCode::Char('g') if control => self.recall = None,
            KeyCode::Enter => {
                if let Some(at) = found.get(recall.picked) {
                    let entry = self.history[*at].clone();
                    self.input.set(&entry);
                    self.walk = None;
                }
                self.recall = None;
            }
            KeyCode::Up => recall.picked = (recall.picked + 1).min(found.len().saturating_sub(1)),
            KeyCode::Char('r') if control => {
                recall.picked = (recall.picked + 1).min(found.len().saturating_sub(1));
            }
            KeyCode::Down => recall.picked = recall.picked.saturating_sub(1),
            KeyCode::Backspace => {
                recall.query.pop();
                recall.picked = 0;
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                recall.query.push(c);
                recall.picked = 0;
            }
            _ => {}
        }
    }

    /// The keys' overlay's lines at `width` columns: every binding of
    /// [`super::keys::KEY_BINDINGS`], its keys, its help and where it acts,
    /// the help wrapped beside the keys.
    #[must_use]
    pub fn help_lines(width: usize) -> Vec<String> {
        const KEYS: usize = 18;
        let mut lines: Vec<String> = wrap(
            "Keys, then commands; Esc closes, Up and Down scroll.",
            width,
        )
        .into_iter()
        .map(|(_, row)| row)
        .collect();
        lines.push(String::new());
        for binding in super::keys::KEY_BINDINGS {
            let body = format!(
                "{} ({})",
                binding.help.replace('`', ""),
                binding.where_words()
            );
            let rows = wrap(&body, width.saturating_sub(KEYS + 1).max(1));
            for (index, (_, row)) in rows.into_iter().enumerate() {
                let keys = if index == 0 {
                    binding.keys.replace('`', "")
                } else {
                    String::new()
                };
                lines.push(format!("{keys:<KEYS$} {}", row.trim_end()));
            }
        }
        // The commands beside the keys, from the one table.
        lines.push(String::new());
        lines.push("Commands; a line that is none of them is a prompt:".to_owned());
        for command in oath_protocol::client_commands::CLIENT_COMMANDS
            .iter()
            .filter(|command| command.client.yes())
        {
            let typed = if command.arguments.is_empty() {
                command.name.to_owned()
            } else {
                format!("{} {}", command.name, command.arguments)
            };
            for (_, row) in wrap(
                &format!("{typed}  {}", command.help.replace('`', "")),
                width,
            ) {
                lines.push(row.trim_end().to_owned());
            }
        }
        lines
    }

    /// The width the keys' overlay wraps to: the transcript's, inside its
    /// border.
    #[must_use]
    pub fn help_width(&self) -> usize {
        usize::from(self.areas().transcript.width.saturating_sub(2)).max(1)
    }

    /// A key while the keys' overlay is open.
    fn help_key(&mut self, key: KeyEvent) {
        let lines = Self::help_lines(self.help_width()).len();
        let page = self.height().saturating_sub(3).max(1);
        let Some(top) = &mut self.help else {
            return;
        };
        match key.code {
            KeyCode::Esc | KeyCode::F(1) | KeyCode::Char('?' | 'q') => self.help = None,
            KeyCode::Up => *top = top.saturating_sub(1),
            KeyCode::Down => *top = (*top + 1).min(lines.saturating_sub(1)),
            KeyCode::PageUp => *top = top.saturating_sub(page),
            KeyCode::PageDown => *top = (*top + page).min(lines.saturating_sub(1)),
            _ => {}
        }
    }

    /// What a copy takes: the message selected, else the latest answer.
    fn copied(&mut self) -> Option<String> {
        let text = self
            .selected
            .and_then(|selected| self.messages.get(selected))
            .or_else(|| self.latest_answer())
            .map(Message::copied);
        if text.is_none() {
            self.say("nothing to copy: select a message, or wait for an answer".to_owned());
        }
        text
    }

    fn latest_answer(&self) -> Option<&Message> {
        self.messages
            .iter()
            .rev()
            .find(|message| message.kind == Kind::Answer)
    }

    /// An action with the transcript focused: scroll, select, search,
    /// copy, open.
    fn reading(&mut self, action: Action) -> Vec<Effect> {
        match action {
            Action::SelectUp => {
                // The banner is never selected.
                let first = self.first_selectable();
                self.selected = match self.selected {
                    None => self
                        .messages
                        .len()
                        .checked_sub(1)
                        .filter(|last| *last >= first),
                    Some(selected) => Some(selected.saturating_sub(1).max(first)),
                };
                self.reveal_selected();
            }
            Action::SelectDown => {
                if let Some(selected) = self.selected {
                    self.selected = Some((selected + 1).min(self.messages.len().saturating_sub(1)));
                    self.reveal_selected();
                }
            }
            Action::Top => {
                self.offset = self.max_offset();
            }
            Action::Bottom => {
                self.offset = 0;
                self.new_below = 0;
            }
            Action::Search => {
                self.search = Some(Search {
                    typing: true,
                    ..Search::default()
                });
            }
            Action::NextMatch => self.walk_matches(true),
            Action::PreviousMatch => self.walk_matches(false),
            Action::CopySelected => {
                if let Some(message) = self.selected.and_then(|s| self.messages.get(s)) {
                    let text = message.copied();
                    return vec![self.copy(text)];
                }
                self.say("select a message to copy it: Up and Down".to_owned());
            }
            Action::ToggleCall => {
                let selected = self.selected;
                if !selected.is_some_and(|index| self.toggle_call(index)) {
                    self.say(
                        "select a tool call to open it: Up and Down, or click its line".to_owned(),
                    );
                }
            }
            Action::CopyAnswer => match self.latest_answer().map(Message::copied) {
                Some(text) => return vec![self.copy(text)],
                None => self.say("no answer to copy yet".to_owned()),
            },
            Action::OpenChange => {
                match self
                    .selected
                    .and_then(|s| self.messages.get(s))
                    .and_then(|message| message.change.clone())
                {
                    Some(change) => {
                        return vec![Effect::Open {
                            folder: self.folder.clone(),
                            path: change.path,
                            line: change.line,
                        }];
                    }
                    None => self.say(
                        "select a tool call that changed a file to open it; `:changes` lists \
                         the latest turn's"
                            .to_owned(),
                    ),
                }
            }
            _ => {}
        }
        Vec::new()
    }

    /// A copy: the loop writes its escape, and the status bar says so,
    /// since no terminal says whether it took it.
    fn copy(&mut self, text: String) -> Effect {
        self.say(format!(
            "copied {} characters (if this terminal takes OSC 52; `:copy file` writes a file)",
            text.chars().count()
        ));
        Effect::Copy(text)
    }

    fn walk_matches(&mut self, forward: bool) {
        if let Some(search) = &mut self.search
            && !search.matches.is_empty()
        {
            let count = search.matches.len();
            search.current = Some(match (search.current, forward) {
                (None, _) => 0,
                (Some(i), true) => (i + 1) % count,
                (Some(i), false) => (i + count - 1) % count,
            });
            self.reveal_match();
        }
    }

    fn scroll_up(&mut self, rows: usize) {
        self.offset = (self.offset + rows).min(self.max_offset());
    }

    fn scroll_down(&mut self, rows: usize) {
        self.offset = self.offset.saturating_sub(rows);
        if self.offset == 0 {
            self.new_below = 0;
        }
    }

    /// The view moved so that the rows of `message`, the line `line` of it
    /// where given, are on screen.
    fn reveal(&mut self, message: usize, line: Option<(usize, usize)>) {
        let rows = self.rows(self.width());
        let total = rows.len();
        let height = self.height();
        let wanted: Vec<usize> = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                row.message == message
                    && line.is_none_or(|(line, start)| {
                        row.line == line
                            && row.start <= start
                            && start < row.start + row.text.chars().count().max(1)
                    })
            })
            .map(|(at, _)| at)
            .collect();
        let (Some(&first), Some(&last)) = (wanted.first(), wanted.last()) else {
            return;
        };
        let top = total.saturating_sub(height + self.offset);
        if first < top {
            self.offset = total.saturating_sub(height + first);
        } else if last >= top + height {
            self.offset = total.saturating_sub(last + 1);
        }
        self.offset = self.offset.min(self.max_offset());
        if self.offset == 0 {
            self.new_below = 0;
        }
    }

    fn reveal_selected(&mut self) {
        if let Some(selected) = self.selected {
            self.reveal(selected, None);
        }
    }

    /// The current match shown, a folded call holding it beneath its head
    /// opened.
    fn reveal_match(&mut self) {
        let found = self
            .search
            .as_ref()
            .and_then(|search| search.current.and_then(|i| search.matches.get(i).copied()));
        if let Some(found) = found {
            let folded = self.messages[found.message].folded();
            if folded && found.line > 0 {
                self.keep_view(|state| {
                    state.set_open(found.message, true);
                });
            }
            self.reveal(found.message, Some((found.line, found.start)));
        }
    }

    fn mouse(&mut self, mouse: MouseEvent) -> Vec<Effect> {
        let areas = self.areas();
        let at = ratatui::layout::Position::new(mouse.column, mouse.row);
        // A picker open: a click on an option chooses it, and one anywhere
        // else closes it.
        if let MouseEventKind::Down(MouseButton::Left) = mouse.kind
            && let Some(area) = self.picker_area()
        {
            if area.contains(at)
                && let Some(row) = usize::from(mouse.row - area.y).checked_sub(1)
                && row + 1 < usize::from(area.height)
            {
                let top = self.picker_top();
                if let Some(picker) = &mut self.picker {
                    picker.picked = top + row;
                }
                if self
                    .picker
                    .as_ref()
                    .is_some_and(|picker| picker.chosen().is_some())
                {
                    return self.picker_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                }
                return Vec::new();
            }
            self.close_picker();
            return Vec::new();
        }
        // The panel first: on a narrow terminal it stands over the
        // transcript's foot. Its first row is its border's.
        if let MouseEventKind::Down(MouseButton::Left) = mouse.kind
            && let Some(panel) = self.panel_area()
            && panel.contains(at)
        {
            // Its first row is its title's, beside the transcript or over
            // it, which folds it.
            return match usize::from(mouse.row - panel.y).checked_sub(1) {
                Some(row) => self.panel_click(row),
                None => {
                    self.panel_fold();
                    Vec::new()
                }
            };
        }
        // Folded, its line opens it.
        if let MouseEventKind::Down(MouseButton::Left) = mouse.kind
            && let Some((bar, _)) = self.panel_bar()
            && bar.contains(at)
        {
            self.open_questions();
            return Vec::new();
        }
        match mouse.kind {
            MouseEventKind::ScrollUp if areas.transcript.contains(at) => self.scroll_up(WHEEL_ROWS),
            MouseEventKind::ScrollDown if areas.transcript.contains(at) => {
                self.scroll_down(WHEEL_ROWS);
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if areas.transcript.contains(at) {
                    self.focus = Focus::Transcript;
                    let rows = self.rows(self.width());
                    let height = self.height();
                    let top = rows.len().saturating_sub(height + self.offset);
                    let index = top + usize::from(mouse.row - areas.transcript.y);
                    if let Some(row) = rows.get(index).filter(|row| {
                        self.messages[row.message].kind != Kind::Banner && row.line != GAP_LINE
                    }) {
                        self.selected = Some(row.message);
                        // A call's head, its arrow among it, opens or
                        // folds it.
                        if row.line == 0 {
                            self.toggle_call(row.message);
                        }
                    }
                } else if areas.input.contains(at) {
                    self.focus = Focus::Input;
                }
            }
            _ => {}
        }
        Vec::new()
    }
}

/// One thing that reached the client.
#[derive(Debug)]
pub enum Input {
    /// What the session loop showed.
    Shown(Shown),
    /// A key, a click, a paste or a resize.
    Terminal(Event),
    /// The loop's tick.
    Tick,
    /// A notice for the status bar, from an effect the loop carried out.
    Said(String),
    /// What the person's editor composed (`:edit`, Ctrl-X Ctrl-E): the
    /// prompt, nothing for an empty file, or why nothing is sent.
    Composed(Result<Option<String>, String>),
    /// What was pasted names files that are there.
    Offered(Offer),
    /// Every theme read again, for `:theme reload`.
    Themes(std::sync::Arc<crate::theme::Catalog>),
}

/// Every match of `query` in `messages`: ignoring case unless the query
/// holds a capital.
#[must_use]
pub fn find(messages: &[Message], query: &str) -> Vec<Match> {
    if query.is_empty() {
        return Vec::new();
    }
    let exact = query.chars().any(char::is_uppercase);
    let fold = |c: char| {
        if exact {
            c
        } else {
            c.to_lowercase().next().unwrap_or(c)
        }
    };
    let needle: Vec<char> = query.chars().map(fold).collect();
    let mut found = Vec::new();
    for (message, held) in messages.iter().enumerate() {
        if held.kind == Kind::Banner {
            continue;
        }
        for (line, text) in held.text.split('\n').enumerate() {
            let hay: Vec<char> = text.chars().map(fold).collect();
            let mut start = 0;
            while start + needle.len() <= hay.len() {
                if hay[start..start + needle.len()] == needle[..] {
                    found.push(Match {
                        message,
                        line,
                        start,
                        len: needle.len(),
                    });
                    start += needle.len();
                } else {
                    start += 1;
                }
            }
        }
    }
    found
}

/// What `:speed` alone offers.
fn speed_choices() -> crate::render::Choices {
    let speed = |label: &str, detail: &str| crate::render::Choice {
        label: label.to_owned(),
        detail: detail.to_owned(),
        line: format!(":speed {label}"),
        current: false,
    };
    crate::render::Choices {
        title: "speed".to_owned(),
        items: vec![
            speed("standard", "the ordinary speed and price"),
            speed("fast", "sooner, at about twice the price"),
            speed("ultrafast", "OpenAI's fastest, at three to six times it"),
            speed("default", "each deployment's own"),
        ],
    }
}
