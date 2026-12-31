//! What a theme styles: every element the client draws, each inheriting
//! from its parent what it does not set.
//!
//! The list is closed and is the client's to keep: the sentinel test
//! (`client/tests_theme.rs`) fails where a style is drawn that no element
//! gives, and where an element draws nothing, and the conformance script
//! holds the names against the proposal's table.

/// An element of the client's screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Element {
    /// Every cell the client draws: the canvas.
    Base,
    /// The header: the folder, the model and its reasoning level.
    Header,
    /// The header's name, `oath`.
    HeaderName,
    /// The person's prompt in the transcript.
    Prompt,
    /// The mark before the person's prompt.
    PromptMark,
    /// The agent's answer.
    Answer,
    /// The label line above an answer.
    AnswerLabel,
    /// An answer while it arrives.
    Streaming,
    /// What the agent writes for you as it works, apart from its answer.
    Progress,
    /// The agent's reasoning, as its provider or its server gives it.
    Thinking,
    /// A heading in an answer.
    Heading,
    /// Strong words in an answer: `**so**`.
    Strong,
    /// Emphasized words in an answer: `*so*`.
    Emphasis,
    /// Code within an answer's line: `` `so` ``.
    Code,
    /// A block of code in an answer.
    CodeBlock,
    /// The gutter beside a block of code or a quote in an answer, and a
    /// rule.
    Gutter,
    /// A link's words in an answer.
    Link,
    /// A tool call's line: its verb and what it came to.
    Tool,
    /// What a call acted on: the file, the command, the query.
    ToolTarget,
    /// The mark of a call that succeeded.
    ToolDone,
    /// A failed call's mark, and what it failed with.
    ToolFailed,
    /// What a call returned, opened.
    ToolOutput,
    /// The rail mark before each line a call returned.
    Rail,
    /// A turn's end.
    Turn,
    /// A failed turn's end, an error.
    Failure,
    /// An event's words.
    Event,
    /// A note, a snapshot.
    Note,
    /// The selected message, drawn over its own style.
    Selection,
    /// A search's match.
    Match,
    /// The current match.
    MatchCurrent,
    /// A pane's border.
    Border,
    /// The focused pane's border.
    BorderFocused,
    /// A pane's title.
    Title,
    /// What the person types.
    Input,
    /// The input mark.
    InputMark,
    /// The status bar.
    Status,
    /// The session's short id.
    StatusSession,
    /// The folder.
    StatusFolder,
    /// The turn's state.
    StatusTurn,
    /// The spinner.
    Spinner,
    /// Tokens and cost.
    StatusUsage,
    /// The context's fill.
    StatusFill,
    /// The part of the fill's bar the context has not filled.
    StatusTrack,
    /// The fill from a warning.
    StatusWarn,
    /// The fill from an alarm.
    StatusAlarm,
    /// The keys and notices at the status bar's right.
    StatusHint,
    /// The folded questions line.
    Questions,
    /// The questions panel's text.
    Panel,
    /// The panel's chosen row.
    PanelPicked,
    /// The held prompt's line.
    Held,
    /// "New below".
    Marker,
    /// An overlay: help, the history's search, a command's output.
    Popup,
    /// A popup's chosen row.
    PopupPicked,
    /// A match in a popup.
    PopupMatch,
    /// A banner line with no style of its own.
    Banner,
    /// The welcome label.
    Welcome,
}

impl Element {
    /// Every element, parents before children.
    pub const ALL: [Self; 56] = [
        Self::Base,
        Self::Header,
        Self::HeaderName,
        Self::Prompt,
        Self::PromptMark,
        Self::Answer,
        Self::AnswerLabel,
        Self::Streaming,
        Self::Progress,
        Self::Thinking,
        Self::Heading,
        Self::Strong,
        Self::Emphasis,
        Self::Code,
        Self::CodeBlock,
        Self::Gutter,
        Self::Link,
        Self::Tool,
        Self::ToolTarget,
        Self::ToolDone,
        Self::ToolFailed,
        Self::ToolOutput,
        Self::Rail,
        Self::Turn,
        Self::Failure,
        Self::Event,
        Self::Note,
        Self::Selection,
        Self::Match,
        Self::MatchCurrent,
        Self::Border,
        Self::BorderFocused,
        Self::Title,
        Self::Input,
        Self::InputMark,
        Self::Status,
        Self::StatusSession,
        Self::StatusFolder,
        Self::StatusTurn,
        Self::Spinner,
        Self::StatusUsage,
        Self::StatusFill,
        Self::StatusTrack,
        Self::StatusWarn,
        Self::StatusAlarm,
        Self::StatusHint,
        Self::Questions,
        Self::Panel,
        Self::PanelPicked,
        Self::Held,
        Self::Marker,
        Self::Popup,
        Self::PopupPicked,
        Self::PopupMatch,
        Self::Banner,
        Self::Welcome,
    ];

    /// Its name in a theme's `[style]`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Header => "header",
            Self::HeaderName => "header_name",
            Self::Prompt => "prompt",
            Self::PromptMark => "prompt_mark",
            Self::Answer => "answer",
            Self::AnswerLabel => "answer_label",
            Self::Streaming => "streaming",
            Self::Progress => "progress",
            Self::Thinking => "thinking",
            Self::Heading => "heading",
            Self::Strong => "strong",
            Self::Emphasis => "emphasis",
            Self::Code => "code",
            Self::CodeBlock => "code_block",
            Self::Gutter => "gutter",
            Self::Link => "link",
            Self::Tool => "tool",
            Self::ToolTarget => "tool_target",
            Self::ToolDone => "tool_done",
            Self::ToolFailed => "tool_failed",
            Self::ToolOutput => "tool_output",
            Self::Rail => "rail",
            Self::Turn => "turn",
            Self::Failure => "failure",
            Self::Event => "event",
            Self::Note => "note",
            Self::Selection => "selection",
            Self::Match => "match",
            Self::MatchCurrent => "match_current",
            Self::Border => "border",
            Self::BorderFocused => "border_focused",
            Self::Title => "title",
            Self::Input => "input",
            Self::InputMark => "input_mark",
            Self::Status => "status",
            Self::StatusSession => "status_session",
            Self::StatusFolder => "status_folder",
            Self::StatusTurn => "status_turn",
            Self::Spinner => "spinner",
            Self::StatusUsage => "status_usage",
            Self::StatusFill => "status_fill",
            Self::StatusTrack => "status_track",
            Self::StatusWarn => "status_warn",
            Self::StatusAlarm => "status_alarm",
            Self::StatusHint => "status_hint",
            Self::Questions => "questions",
            Self::Panel => "panel",
            Self::PanelPicked => "panel_picked",
            Self::Held => "held",
            Self::Marker => "marker",
            Self::Popup => "popup",
            Self::PopupPicked => "popup_picked",
            Self::PopupMatch => "popup_match",
            Self::Banner => "banner",
            Self::Welcome => "welcome",
        }
    }

    /// The element `name` names.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|element| element.name() == name)
    }

    /// The element it inherits from; `None` for `base`, and for
    /// `selection`, which is drawn over the element beneath it.
    #[must_use]
    pub const fn parent(self) -> Option<Self> {
        Some(match self {
            Self::Base | Self::Selection => return None,
            Self::PromptMark => Self::Prompt,
            Self::Thinking => Self::Progress,
            Self::HeaderName => Self::Header,
            Self::AnswerLabel
            | Self::Streaming
            | Self::Heading
            | Self::Strong
            | Self::Emphasis
            | Self::Code
            | Self::CodeBlock
            | Self::Gutter
            | Self::Link => Self::Answer,
            Self::ToolTarget | Self::ToolDone | Self::ToolFailed => Self::Tool,
            Self::Rail => Self::ToolOutput,
            Self::MatchCurrent => Self::Match,
            Self::BorderFocused | Self::Title => Self::Border,
            Self::InputMark => Self::Input,
            Self::StatusSession
            | Self::StatusFolder
            | Self::StatusTurn
            | Self::StatusUsage
            | Self::StatusFill
            | Self::StatusTrack
            | Self::StatusHint => Self::Status,
            Self::Spinner => Self::StatusTurn,
            Self::StatusWarn | Self::StatusAlarm => Self::StatusFill,
            Self::PanelPicked => Self::Panel,
            Self::PopupPicked | Self::PopupMatch => Self::Popup,
            Self::Welcome => Self::Banner,
            Self::Header
            | Self::Prompt
            | Self::Answer
            | Self::Tool
            | Self::ToolOutput
            | Self::Turn
            | Self::Failure
            | Self::Event
            | Self::Note
            | Self::Progress
            | Self::Match
            | Self::Border
            | Self::Input
            | Self::Status
            | Self::Questions
            | Self::Panel
            | Self::Held
            | Self::Marker
            | Self::Popup
            | Self::Banner => Self::Base,
        })
    }

    /// Whether it is drawn over the element beneath it, changing only what
    /// it sets: the selection alone.
    #[must_use]
    pub const fn layered(self) -> bool {
        matches!(self, Self::Selection)
    }

    /// Whether it carries what a person must read, and so is checked
    /// against its background.
    #[must_use]
    pub const fn protected(self) -> bool {
        matches!(
            self,
            Self::Answer
                | Self::Prompt
                | Self::Heading
                | Self::Strong
                | Self::Emphasis
                | Self::Code
                | Self::CodeBlock
                | Self::Link
                | Self::Failure
                | Self::Tool
                | Self::ToolTarget
                | Self::ToolDone
                | Self::ToolFailed
                | Self::Progress
                | Self::Thinking
                | Self::Event
                | Self::Note
                | Self::Questions
                | Self::Panel
                | Self::PanelPicked
                | Self::Held
                | Self::Input
                | Self::Status
                | Self::StatusHint
                | Self::StatusWarn
                | Self::StatusAlarm
        )
    }
}

/// The sets of elements that must stay apart, each a distinction a person
/// reads: the fill plain, at a warning and at an alarm; text, a match and the
/// current match; a row picked and not, in the panel and in a popup; a pane
/// focused and not. The selection is checked apart, since it is drawn over
/// another.
pub const DISTINCT: [&[Element]; 5] = [
    &[
        Element::StatusFill,
        Element::StatusWarn,
        Element::StatusAlarm,
    ],
    &[Element::Base, Element::Match, Element::MatchCurrent],
    &[Element::Panel, Element::PanelPicked],
    &[Element::Popup, Element::PopupPicked],
    &[Element::Border, Element::BorderFocused],
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_element_has_a_name_of_its_own_and_its_parent_comes_before_it() {
        for (at, element) in Element::ALL.iter().enumerate() {
            assert_eq!(Element::named(element.name()), Some(*element));
            if let Some(parent) = element.parent() {
                let parent_at = Element::ALL.iter().position(|e| *e == parent).unwrap();
                assert!(parent_at < at, "{element:?}");
            }
        }
        let mut names: Vec<_> = Element::ALL.iter().map(|e| e.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Element::ALL.len());
    }
}
