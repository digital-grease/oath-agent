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
}

impl ClientRenderer {
    pub(crate) const fn new(shown: mpsc::UnboundedSender<Shown>) -> Self {
        Self { shown }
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

    fn snapshot(&mut self, snapshot: &SessionSnapshot, replayed: bool) {
        // The line shell's words for it, as one block.
        let mut kept = Kept(Vec::new());
        kept.snapshot(snapshot, replayed);
        let _ = self.shown.send(Shown::Snapshot {
            lines: kept.0,
            snapshot: Box::new(snapshot.clone()),
        });
    }

    fn event(&mut self, frame: &EventFrame) {
        let _ = self.shown.send(Shown::Frame(Box::new(frame.clone())));
    }

    fn wants_person(&mut self, why: crate::render::Wanted) {
        let _ = self.shown.send(Shown::Wanted(why));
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
