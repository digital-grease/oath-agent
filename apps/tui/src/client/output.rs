//! The seam between the session loop and the client's screen.
//!
//! The client drives the same session loop the line shell runs
//! ([`crate::Shell::run_from`], [`crate::shell::first_prompt_from`]), so a
//! command typed into either does the same. What the loop shows reaches the
//! screen through a [`ClientRenderer`], what the person sends reaches the loop
//! through a [`ClientInput`], each a channel.

use oath_protocol::dto::SessionSnapshot;
use oath_protocol::envelope::EventFrame;
use tokio::sync::mpsc;

use super::state::Shown;
use crate::render::Renderer;
use crate::shell::LineSource;

/// The renderer the session loop draws through, its every line, snapshot
/// and frame handed to the screen.
#[derive(Debug)]
pub struct ClientRenderer {
    shown: mpsc::UnboundedSender<Shown>,
    /// Whether what a model says beside its answer is shown.
    thinking: bool,
}

impl ClientRenderer {
    pub(crate) const fn new(shown: mpsc::UnboundedSender<Shown>, thinking: bool) -> Self {
        Self { shown, thinking }
    }
}

/// A renderer keeping the lines it is given, for a snapshot's lines.
struct Kept(Vec<String>);

impl Renderer for Kept {
    fn line(&mut self, text: &str) {
        self.0.push(text.to_owned());
    }
}

impl Renderer for ClientRenderer {
    fn line(&mut self, text: &str) {
        // A screen that has gone leaves the session as it is.
        let _ = self.shown.send(Shown::Line(text.to_owned()));
    }

    fn ended(&mut self, why: &str) {
        let _ = self.shown.send(Shown::Ended(why.to_owned()));
    }

    fn snapshot(&mut self, snapshot: &SessionSnapshot, replayed: bool) {
        // The line shell's words for it, as one block.
        let mut kept = Kept(Vec::new());
        kept.snapshot(snapshot, replayed);
        let _ = self.shown.send(Shown::Snapshot {
            lines: kept.0,
            snapshot: Box::new(snapshot.clone()),
        });
    }

    fn turn_thinking(&mut self) -> bool {
        self.thinking = !self.thinking;
        self.thinking
    }

    fn event(&mut self, frame: &EventFrame) {
        if !self.thinking && crate::render::said_beside(frame) {
            return;
        }
        let _ = self.shown.send(Shown::Frame(Box::new(frame.clone())));
        panic_if_asked(frame);
    }

    // The last exchange drawn as the client draws any prompt and answer,
    // its Markdown among it, under the line saying what it is.
    fn recap(&mut self, frames: &[EventFrame], root_agent: Option<oath_core::ids::AgentId>) {
        let recapped = crate::shell::recap_frames(frames, root_agent);
        if recapped.is_empty() {
            return;
        }
        let _ = self
            .shown
            .send(Shown::Line("(the last exchange)".to_owned()));
        for frame in recapped {
            let _ = self.shown.send(Shown::Frame(Box::new(frame.clone())));
        }
    }

    // A picker where there is something to pick; otherwise the lines that
    // say there is nothing, in the transcript.
    fn choose(&mut self, choices: &crate::render::Choices, lines: &[String]) {
        if choices.items.is_empty() {
            for line in lines {
                let _ = self.shown.send(Shown::Line(line.clone()));
            }
        } else {
            let _ = self.shown.send(Shown::Choose(choices.clone()));
        }
    }

    fn asks(&mut self, label: &str, hidden: bool) {
        self.line(&format!("({label})"));
        let _ = self.shown.send(Shown::Asks { hidden });
    }

    fn asked_no_more(&mut self) {
        let _ = self.shown.send(Shown::AskedNoMore);
    }

    fn with_next(&mut self, files: &[String]) {
        let _ = self.shown.send(Shown::WithNext(files.to_vec()));
    }

    fn unsent(&mut self, message: &str) {
        let _ = self.shown.send(Shown::Unsent(message.to_owned()));
    }

    fn heading(&mut self, model: Option<&str>, reasoning: Option<&str>) {
        let _ = self.shown.send(Shown::Heading {
            model: model.map(str::to_owned),
            reasoning: reasoning.map(str::to_owned),
        });
    }

    fn wants_person(&mut self, why: crate::render::Wanted) {
        let _ = self.shown.send(Shown::Wanted(why));
    }

    fn followed(&mut self, more: crate::kept::Followed) {
        let _ = self.shown.send(Shown::Followed(Box::new(more)));
    }

    fn overlay(&mut self, title: &str, lines: &[String]) {
        let _ = self.shown.send(Shown::Overlay {
            title: title.to_owned(),
            lines: lines.to_vec(),
        });
    }
}

/// What the person sent from the client, for the session loop: each
/// prompt or command whole, however many lines it holds.
#[derive(Debug)]
pub struct ClientInput {
    sent: mpsc::UnboundedReceiver<String>,
}

impl ClientInput {
    pub(crate) const fn new(sent: mpsc::UnboundedReceiver<String>) -> Self {
        Self { sent }
    }
}

impl LineSource for ClientInput {
    async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        // Cancel safe: a receive dropped before it completes takes nothing.
        Ok(self.sent.recv().await)
    }
}

/// A panic in the session loop asked for by a test, once it has shown a
/// frame holding what `OATH_TEST_SESSION_PANIC` names; in a build without
/// the `test-panic` feature the variable is never read.
#[cfg(feature = "test-panic")]
fn panic_if_asked(frame: &EventFrame) {
    if let Some(asked) = std::env::var_os("OATH_TEST_SESSION_PANIC")
        && let Some(asked) = asked.to_str()
        && !asked.is_empty()
        && frame.data.to_string().contains(asked)
    {
        panic!("the session loop panicked, as OATH_TEST_SESSION_PANIC asked");
    }
}

#[cfg(not(feature = "test-panic"))]
const fn panic_if_asked(_frame: &EventFrame) {}
