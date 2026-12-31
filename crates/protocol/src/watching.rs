//! A browser its person watches and takes over: what `browser.list`, `browser.look`,
//! `browser.take_over`, `browser.give_back`, `browser.input` and `browser.end` carry.
//!
//! A look is asked for each time, and answered once there is a new picture or the time to wait for
//! one is over, so a client that draws slowly is sent no more than it draws. What a person does by
//! hand is sent in the order they did it, one request at a time: requests are served side by side.
//!
//! What they type may be a password. It is in the request and nowhere else: no event has it, and it
//! is never shown for debugging.

use oath_core::ids::{AgentId, BrowserId, SessionId, TaskId};
use serde::{Deserialize, Serialize};

/// The longest a look waits for a new picture, in milliseconds.
pub const MAX_LOOK_WAIT_MS: u32 = 10_000;

/// The most inputs one request carries.
pub const MAX_INPUTS: usize = 200;

/// The most of one input's words, in bytes.
pub const MAX_INPUT_WORDS: usize = 64 * 1024;

/// The most of a file one input carries, in bytes, before it is written in base64.
pub const MAX_FILE_PART: usize = 384 * 1024;

/// The largest file given to a page by hand, in bytes.
pub const MAX_HANDED_FILE: usize = 64 * 1024 * 1024;

/// What a browser's pages are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BrowserPages {
    /// What its agent serves itself.
    Own,
    /// Sites of the web.
    Web,
    /// Machines of its person's own network.
    Near,
    /// One site, where its person is signed in with it.
    SignedIn,
}

impl From<oath_core::sandbox::BrowserPages> for BrowserPages {
    fn from(pages: oath_core::sandbox::BrowserPages) -> Self {
        match pages {
            oath_core::sandbox::BrowserPages::Own => Self::Own,
            oath_core::sandbox::BrowserPages::Web => Self::Web,
            oath_core::sandbox::BrowserPages::Near => Self::Near,
            oath_core::sandbox::BrowserPages::SignedIn => Self::SignedIn,
        }
    }
}

/// Whose hands a browser is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BrowserHands {
    /// Its agent's.
    Agents,
    /// The asker's.
    Yours,
    /// Somebody else's.
    Anothers,
}

/// One tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserTab {
    /// What its agent calls it: `web-1`.
    pub name: String,
    /// Where it is.
    pub address: String,
    /// Its title.
    pub title: String,
}

/// A browser at work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserSummary {
    /// It.
    pub browser_id: BrowserId,
    /// The session it is of.
    pub session_id: SessionId,
    /// The agent whose it is.
    pub agent_id: AgentId,
    /// The task of an agent program, where it is that one's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task: Option<TaskId>,
    /// What its pages are.
    pub pages: BrowserPages,
    /// The site its person is signed in to with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_in_to: Option<String>,
    /// Its tabs.
    pub tabs: Vec<BrowserTab>,
    /// The step its agent is at, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doing: Option<String>,
    /// Whose hands it is in.
    pub hands: BrowserHands,
}

/// Parameters for `browser.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserListParams {
    /// Those of this session alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result of `browser.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserListResult {
    /// Each, the earliest started first.
    pub browsers: Vec<BrowserSummary>,
}

/// Parameters for `browser.look`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserLookParams {
    /// The browser.
    pub browser_id: BrowserId,
    /// The number of the picture that was had last, 0 for none.
    #[serde(default)]
    pub after: u64,
    /// How long a later one is waited for, in milliseconds, at most
    /// [`MAX_LOOK_WAIT_MS`].
    #[serde(default)]
    pub wait_ms: u32,
}

/// A box a page has put up, which it waits on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserDialog {
    /// `alert`, `confirm`, `prompt`, `beforeunload`, or `password` where the server
    /// asks for a name and a password.
    pub kind: String,
    /// What it says.
    pub message: String,
}

/// Result of `browser.look`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserLookResult {
    /// The browser as it is now.
    pub browser: BrowserSummary,
    /// The number of its last picture.
    pub number: u64,
    /// It, a JPEG in base64, where it is later than the one that was had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    /// How wide the page's view is, by its own measure, which an input's place is told in.
    pub width: u32,
    /// How high.
    pub height: u32,
    /// The tab shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<String>,
    /// Whether its page is on its way somewhere.
    pub loading: bool,
    /// The box its page waits on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialog: Option<BrowserDialog>,
    /// The hosts the asker typed at since they took it over: given back, it is worked there as
    /// them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub typed_at: Vec<String>,
    /// Which time its page asks for a file, where it waits for one: the same number is
    /// the same asking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asks_for_file: Option<u64>,
}

impl std::fmt::Debug for BrowserLookResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserLookResult")
            .field("browser", &self.browser)
            .field("number", &self.number)
            .field("picture", &self.picture.as_ref().map(String::len))
            .finish_non_exhaustive()
    }
}

/// Parameters for `browser.give_back`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserGiveBackParams {
    /// The browser.
    pub browser_id: BrowserId,
    /// Whether the asker signed in there, or gave it anything of theirs, without
    /// typing: absent where they have not said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of_mine: Option<bool>,
}

/// Parameters for `browser.take_over` and `browser.end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserNamedParams {
    /// The browser.
    pub browser_id: BrowserId,
}

/// Result of `browser.take_over`: it is in the asker's hands, and its agent waits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserTakeOverResult {}

/// Result of `browser.give_back`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserGiveBackResult {
    /// The site its agent goes on at as the person, where they typed there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_you_at: Option<String>,
    /// The site that keeps something new of whoever is there: it is not given back
    /// until the asker says, by `of_mine`, whether that is a sign-in of theirs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asks_about: Option<String>,
}

/// Result of `browser.end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserEndResult {}

/// A pointer's button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PointerButton {
    /// The first.
    Left,
    /// The one that opens what more there is.
    Right,
    /// The wheel's.
    Middle,
}

/// What a pointer does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PointerDoes {
    /// It moves, with the button named down, if one is.
    Moves,
    /// The button goes down.
    Down,
    /// It comes up.
    Up,
}

/// The keys held as something is done.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct HeldKeys {
    /// Alt, or Option.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub alt: bool,
    /// Ctrl.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ctrl: bool,
    /// The one with the system's sign.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub meta: bool,
    /// Shift.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shift: bool,
}

/// One thing a person does by hand.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BrowserInput {
    /// The pointer moves, or a button of it goes down or up.
    Pointer {
        /// Which.
        does: PointerDoes,
        /// Across, from the left of the view.
        x: i32,
        /// Down, from its top.
        y: i32,
        /// The button.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        button: Option<PointerButton>,
        /// How many presses in a row this is.
        #[serde(default)]
        presses: u32,
        /// The keys held.
        #[serde(default)]
        held: HeldKeys,
    },
    /// The wheel turns.
    Wheel {
        /// Across, from the left of the view.
        x: i32,
        /// Down, from its top.
        y: i32,
        /// How far across.
        across: i32,
        /// How far down.
        down: i32,
        /// The keys held.
        #[serde(default)]
        held: HeldKeys,
    },
    /// A key goes down or up.
    Key {
        /// Whether it goes down.
        down: bool,
        /// What it is, or types: `Enter`, `a`.
        key: String,
        /// Where it is on the keyboard: `KeyA`.
        code: String,
        /// Its old number.
        #[serde(default)]
        number: u16,
        /// The keys held.
        #[serde(default)]
        held: HeldKeys,
    },
    /// Words put in at once: pasted, or written by what writes for them.
    Words {
        /// They.
        words: String,
    },
    /// One of the choices of the list that came down.
    Choose {
        /// Which, from 0.
        index: u32,
    },
    /// The page's box is answered.
    Answer {
        /// Yes, or no.
        accept: bool,
        /// What was written in it: for one that asks for a name and a password, the
        /// name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        words: Option<String>,
        /// The password, for that one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    /// The next part of the file the page asked for, at most [`MAX_FILE_PART`] bytes of it.
    File {
        /// What it is called.
        name: String,
        /// The part, in base64.
        part: String,
        /// Whether it is the last.
        last: bool,
    },
    /// To an address.
    Go {
        /// It.
        address: String,
    },
    /// Back.
    Back,
    /// Forward.
    Forward,
    /// The page again.
    Reload,
    /// Another tab.
    Tab {
        /// What it is called.
        name: String,
    },
    /// A tab closed.
    CloseTab {
        /// What it is called.
        name: String,
    },
}

impl std::fmt::Debug for BrowserInput {
    /// What kind it is, and nothing of it: it may be a letter of a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pointer { .. } => "Pointer",
            Self::Wheel { .. } => "Wheel",
            Self::Key { .. } => "Key",
            Self::Words { .. } => "Words",
            Self::Choose { .. } => "Choose",
            Self::Answer { .. } => "Answer",
            Self::File { .. } => "File",
            Self::Go { .. } => "Go",
            Self::Back => "Back",
            Self::Forward => "Forward",
            Self::Reload => "Reload",
            Self::Tab { .. } => "Tab",
            Self::CloseTab { .. } => "CloseTab",
        })
    }
}

/// Parameters for `browser.input`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserInputParams {
    /// The browser.
    pub browser_id: BrowserId,
    /// What was done, in order, at most [`MAX_INPUTS`].
    pub inputs: Vec<BrowserInput>,
}

/// One of a list's choices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserChoice {
    /// What it says.
    pub words: String,
    /// Whether it cannot be taken.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// Whether it is taken now.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub chosen: bool,
}

/// A list of choices that came down on a page, which no picture shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserChoices {
    /// Where it is, from the left of the view.
    pub left: i32,
    /// Its field's top.
    pub top: i32,
    /// Its field's end, under which it comes down.
    pub bottom: i32,
    /// How wide its field is.
    pub width: i32,
    /// They.
    pub options: Vec<BrowserChoice>,
}

/// Result of `browser.input`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BrowserInputResult {
    /// What the pointer looks like where it is, as a page names it: `text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    /// The list of choices that came down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choices: Option<BrowserChoices>,
    /// What was copied of the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copied: Option<String>,
}

impl std::fmt::Debug for BrowserInputResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserInputResult")
            .field("pointer", &self.pointer)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What is typed may be a password, and is in no log of a request.
    #[test]
    fn what_a_person_types_is_shown_nowhere_for_debugging() {
        let params = BrowserInputParams {
            browser_id: BrowserId::generate(),
            inputs: vec![
                BrowserInput::Words {
                    words: "hunter2".into(),
                },
                BrowserInput::Key {
                    down: true,
                    key: "h".into(),
                    code: "KeyH".into(),
                    number: 72,
                    held: HeldKeys::default(),
                },
            ],
        };
        let shown = format!("{params:?}");
        assert!(shown.ends_with("inputs: [Words, Key] }"), "{shown}");
        let wire = serde_json::to_value(&params).unwrap();
        assert_eq!(wire["inputs"][0]["kind"], "WORDS");
        assert_eq!(
            serde_json::from_value::<BrowserInputParams>(wire).unwrap(),
            params
        );
        let copied = BrowserInputResult {
            copied: Some("hunter2".into()),
            ..BrowserInputResult::default()
        };
        assert!(!format!("{copied:?}").contains("hunter2"));
    }
}
