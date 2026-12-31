//! What a model says beside its answer, in the full-screen client.
//!
//! What it writes for its person as it works stands where it was said, as a
//! block of its own. Its reasoning is shown as it comes, the last few lines of
//! it, and folded to one line once its call ends, which opens on the whole: it
//! is held by this client while it is open and is nowhere else, neither in the
//! session's record nor in what the client prints as it leaves.
//!
//! A call may go on with an answer its provider cut off, and what it writes then
//! goes on in the blocks the cut call left.

use oath_protocol::dto::Thinking;
use oath_protocol::envelope::EventFrame;

use super::state::{ClientState, Kind, Message, drawable};

/// How many lines of a model's reasoning are shown as it comes.
///
/// **Provisional**: enough to follow it by, and few enough that the answer and
/// the calls stay in view.
const LINES_ARRIVING: usize = 6;

/// A model's reasoning, as it was shown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Thought {
    /// Whether its call has ended.
    done: bool,
    /// Whether the whole of it is shown.
    pub(super) open: bool,
}

impl Thought {
    /// Whether only its first line is drawn.
    pub(super) const fn folded(&self) -> bool {
        self.done && !self.open
    }

    /// Its text, of `whole`: the last of it while it comes and is not opened;
    /// otherwise how long it is and then the whole of it, of which a folded one
    /// draws the first line.
    fn text(&self, whole: &str) -> String {
        let lines: Vec<&str> = whole
            .lines()
            .map(str::trim_end)
            .skip_while(|line| line.is_empty())
            .collect();
        let count = format!(
            "  thought · {} {}",
            lines.len(),
            if lines.len() == 1 { "line" } else { "lines" }
        );
        let whole = self.open || self.done;
        let (mut text, shown) = if whole {
            (count, &lines[..])
        } else {
            let last = lines.len().saturating_sub(LINES_ARRIVING);
            (String::new(), &lines[last..])
        };
        for line in shown {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str("  ");
            text.push_str(line);
        }
        text
    }
}

impl Message {
    /// Its text drawn again as far as it has come: an answer's from its
    /// Markdown, a thought's from its fold, and what the model writes for its
    /// person as it stands.
    pub(super) fn redraw_arriving(&mut self) {
        if self.kind == Kind::Streaming {
            self.render("");
            return;
        }
        let whole = self.source.clone().unwrap_or_default();
        self.text = match &self.thought {
            Some(thought) => thought.text(&whole),
            None => whole.trim().to_owned(),
        };
        self.unwrap_rows();
    }
}

/// How a call that was writing ended, for what it had shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// It answered.
    Answered,
    /// It answered as far as it could, and the next call goes on with it.
    GoesOn,
    /// It failed or was cancelled: what it wrote was never an answer.
    Lost,
}

impl ClientState {
    /// A piece of what the call `invocation` writes arrives, of what is drawn as
    /// `kind`: in the block it is already in, or the one that the call it goes on
    /// with left, or one of its own.
    pub(super) fn arrives(&mut self, kind: Kind, invocation: Option<String>, text: &str) {
        let width = self.width();
        let own = self.messages.iter().rposition(|message| {
            message.kind == kind && message.arriving && message.invocation == invocation
        });
        let left = || {
            self.messages.iter().rposition(|message| {
                message.kind == kind && message.held.is_some() && message.invocation.is_none()
            })
        };
        let Some(index) = own.or_else(left) else {
            let mut message = Message::new(kind, "");
            message.source = Some(drawable(text));
            message.invocation = invocation;
            message.arriving = true;
            if kind == Kind::Thinking {
                message.thought = Some(Thought {
                    done: false,
                    open: self.calls_open,
                });
            }
            message.redraw_arriving();
            self.push(message);
            return;
        };
        let below_top = self.offset > 0 && self.row_start(index) >= self.top();
        let message = &mut self.messages[index];
        let before = message.rows(index, width).len();
        message.invocation = invocation;
        message
            .source
            .get_or_insert_with(String::new)
            .push_str(&drawable(text));
        message.redraw_arriving();
        let after = message.rows(index, width).len();
        // Its rows grew within or beneath a view standing above the end, which
        // stays on what it showed.
        if below_top {
            self.offset = (self.offset + after).saturating_sub(before);
        }
        self.research();
    }

    /// A piece of what a model says beside its answer, as `frame` brings it.
    pub(super) fn thinks(&mut self, frame: &EventFrame) {
        let field = |name: &str| frame.data.get(name).and_then(serde_json::Value::as_str);
        let said = frame
            .data
            .get("said")
            .and_then(|said| serde_json::from_value(said.clone()).ok());
        let kind = match said {
            Some(Thinking::Progress) => Kind::Progress,
            _ => Kind::Thinking,
        };
        let invocation = field("invocation_id").map(str::to_owned);
        self.arrives(kind, invocation, field("text").unwrap_or_default());
    }

    /// The call `frame` names ended: what it wrote is an answer's, or goes on in
    /// the next call's, or never was one.
    pub(super) fn call_ended(&mut self, frame: &EventFrame) {
        let invocation = frame
            .data
            .get("invocation_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let flag = |name: &str| frame.data.get(name).and_then(serde_json::Value::as_bool);
        let finish = frame
            .data
            .get("finish_reason")
            .and_then(serde_json::Value::as_str);
        let ended = if flag("goes_on") == Some(true) {
            Ended::GoesOn
        } else if matches!(finish, Some("ERROR" | "CANCELLED")) {
            Ended::Lost
        } else {
            Ended::Answered
        };
        self.keep_view(|state| {
            for message in &mut state.messages {
                if !message.arriving || message.invocation != invocation {
                    continue;
                }
                let whole = message.source.as_ref().map_or(0, String::len);
                match (ended, message.held) {
                    (Ended::GoesOn, _) => {
                        message.held = Some(whole);
                        message.invocation = None;
                    }
                    // What the call before it had written stays, for another to
                    // go on with.
                    (Ended::Lost, Some(held)) => {
                        if let Some(source) = &mut message.source {
                            source.truncate(held);
                        }
                        message.invocation = None;
                        message.redraw_arriving();
                    }
                    (Ended::Lost | Ended::Answered, _) => {
                        // An answer's text stays until its message takes its place.
                        message.settled = ended == Ended::Lost || message.kind == Kind::Streaming;
                        if let Some(thought) = &mut message.thought {
                            thought.done = true;
                            message.arriving = false;
                            message.redraw_arriving();
                        }
                    }
                }
            }
        });
        // What no answer holds goes.
        if ended == Ended::Lost {
            self.remove_arriving(|message| message.invocation == invocation && message.settled);
        }
    }

    /// What a model wrote for its person in the call `frame` names is recorded:
    /// what was shown of it as it came gives way to that, where it stood.
    pub(super) fn progress_recorded(&mut self, frame: &EventFrame) {
        let invocation = frame
            .data
            .get("invocation_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        self.gives_way(&invocation);
        if let Some(text) = crate::render::text_of(frame, "content") {
            self.push(Message::new(Kind::Progress, &text));
        }
    }

    /// What was shown, as it came, of what the call `invocation` wrote for its
    /// person goes: what is recorded of it takes its place.
    pub(super) fn gives_way(&mut self, invocation: &Option<String>) {
        self.remove_arriving(|message| {
            message.kind == Kind::Progress
                && (message.invocation == *invocation || message.held.is_some())
        });
    }

    /// A message completed, or the turn ended: nothing more comes for any block
    /// that was arriving, and an answer's streamed text gives way.
    pub(super) fn nothing_more_arrives(&mut self) {
        self.keep_view(|state| {
            for message in &mut state.messages {
                if message.arriving
                    && let Some(thought) = &mut message.thought
                {
                    thought.done = true;
                    message.arriving = false;
                    message.redraw_arriving();
                }
            }
        });
        self.remove_arriving(|message| message.kind == Kind::Streaming);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A thought shows its last lines as it comes, one line once it is done, and
    // the whole of it where it is opened.
    #[test]
    fn a_thought_shows_its_last_lines_then_one_and_opens_on_the_whole() {
        let whole: String = (1..=9).map(|n| format!("line {n}\n")).collect();
        let mut thought = Thought::default();
        let arriving = thought.text(&whole);
        assert_eq!(arriving.lines().count(), LINES_ARRIVING);
        assert!(arriving.starts_with("  line 4") && arriving.ends_with("  line 9"));
        thought.done = true;
        assert!(thought.folded(), "its first line alone is drawn");
        let done = thought.text(&whole);
        assert_eq!(done.lines().next(), Some("  thought · 9 lines"));
        assert_eq!(done.lines().count(), 10, "a search reaches the whole");
        assert!(thought.text("one").starts_with("  thought · 1 line\n"));
        thought.open = true;
        assert!(!thought.folded());
        assert_eq!(thought.text(&whole), done);
    }
}
