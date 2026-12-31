//! What a model says beside its answer, in the line shell.
//!
//! What it writes for its person as it works is a line once it is recorded. Its
//! reasoning is printed a line at a time as it comes, since a line shell cannot
//! write over what it has printed, and is recorded nowhere.

use oath_protocol::dto::Thinking;
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;

/// What leads a line a model said beside its answer.
pub const THINKING_MARK: &str = "~ ";

/// `text` as a model said it beside its answer: each line behind
/// [`THINKING_MARK`], the empty ones left out.
#[must_use]
pub fn thinking_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            format!(
                "{THINKING_MARK}{}",
                oath_core::text::reveal(line.trim_end())
            )
        })
        .collect()
}

/// A model's reasoning as it arrives, held until each line of it is whole.
#[derive(Debug, Default)]
pub(super) struct Arriving {
    held: String,
}

impl Arriving {
    /// Nothing of it yet.
    pub(super) const fn new() -> Self {
        Self {
            held: String::new(),
        }
    }

    /// The lines `frame` completes: of reasoning, those it ends; and before any
    /// other frame, what was left of one.
    pub(super) fn lines(&mut self, frame: &EventFrame) -> Vec<String> {
        if frame.event != PublicEvent::AgentThinkingDelta {
            return thinking_lines(&std::mem::take(&mut self.held));
        }
        let said = frame
            .data
            .get("said")
            .and_then(|said| serde_json::from_value(said.clone()).ok());
        // What it writes for its person is printed once, when it is recorded.
        if said == Some(Thinking::Progress) {
            return Vec::new();
        }
        self.held.push_str(
            frame
                .data
                .get("text")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default(),
        );
        match self.held.rfind('\n') {
            Some(end) => {
                let rest = self.held.split_off(end + 1);
                thinking_lines(&std::mem::replace(&mut self.held, rest))
            }
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(event: PublicEvent, data: serde_json::Value) -> EventFrame {
        EventFrame {
            protocol: oath_protocol::envelope::ProtocolVersion::CURRENT.major,
            cursor: None,
            event,
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: None,
            data,
        }
    }

    // A line shell prints a model's reasoning a line at a time, what is left of
    // one before anything else, and what the model writes for its person once,
    // when it is recorded.
    #[test]
    fn reasoning_is_printed_a_line_at_a_time_and_progress_once() {
        let mut arriving = Arriving::new();
        let mut said = |said: &str, text: &str| {
            arriving.lines(&frame(
                PublicEvent::AgentThinkingDelta,
                serde_json::json!({ "said": said, "text": text }),
            ))
        };
        assert!(said("REASONING", "which ").is_empty());
        assert_eq!(said("REASONING", "file?\n\nthe par"), ["~ which file?"]);
        assert!(said("PROGRESS", "Reading it.\n").is_empty());
        let recorded = frame(
            PublicEvent::AssistantProgressRecorded,
            serde_json::json!({ "content": { "text": "Reading it." } }),
        );
        assert_eq!(arriving.lines(&recorded), ["~ the par"]);
        assert_eq!(crate::render::words(&recorded).unwrap(), "~ Reading it.");
    }
}
