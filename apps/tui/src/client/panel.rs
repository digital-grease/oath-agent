//! The questions panel, answering in place, the prompt held while a
//! question waits, and the overlays a command opens.
//!
//! Every question the session waits on its person for, approvals, the
//! agent's questions and sign-ins ([`crate::questions`]), is listed in the
//! panel oldest first, the selected one opened: an approval with each
//! answer it offers and that answer's reach, read from what the host would
//! mint (`PendingApproval.reach[]`). Folded until the person opens it: while
//! questions wait it is one line at the transcript's foot, how many and how to
//! open it, and the transcript has every column; Ctrl-Q or a click on that line
//! opens it, beside the transcript from [`super::layout::PANEL_BESIDE_FROM`]
//! columns and over the transcript's foot when narrower, and Esc, Ctrl-Q again
//! or a click on its title folds it. It folds once none waits. A question
//! arriving never takes the focus, nor opens it.
//!
//! An answer goes to the session loop as the `:a` command the line shell
//! takes, naming the approval whole, so both clients answer through the
//! same `approval.resolve` on the person's own connection. A `policy` answer, a
//! standing rule, asks once more in the panel and is sent with `yes` only after
//! the second `p`. An answer whose reach the host did not give is not offered,
//! `deny` excepted. A prompt typed while an approval or a question waits is
//! held, never sent where the host would take it for an answer, and sent once a
//! turn has ended and nothing waits; `:drop` discards it. The agent's question
//! is answered in the input box only once the person chose it in the panel.

use oath_core::ids::short_form;
use oath_protocol::dto::ApprovalAnswer;
use ratatui::layout::Rect;

use super::state::{ClientState, Effect, Focus, wrap};
use crate::questions::Question;
use crate::render::{answer_letter, answer_word, answerable, reach_words};

/// An overlay a command opened: `:status`, `:usage`, `:context` or an
/// approval whole, scrolled and searched as the transcript is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overlay {
    /// What it shows.
    pub title: String,
    /// Its lines, every character no person can see written as its escape.
    pub lines: Vec<String>,
    /// The first line shown.
    pub top: usize,
    /// A search of it, typed or kept.
    pub search: Option<OverlaySearch>,
    /// The program whose output it shows as it comes, where it does.
    pub follows: Option<Follows>,
}

/// The program an overlay follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Follows {
    /// Which following of it this is ([`crate::kept::Followed`]).
    pub number: u64,
    /// Whether it stays at its end as more comes: until its person looks further up.
    pub at_end: bool,
    /// Whether its last line is not finished, and is written again as more comes.
    pub unfinished: bool,
    /// Held for as long as it is open, which is how whoever asks for more knows.
    pub open: std::sync::Arc<()>,
}

/// The most lines an overlay that follows a program keeps, the latest.
///
/// **Provisional**: as many as a terminal is likely to keep.
const FOLLOWED_LINES: usize = 20_000;

/// A search of an overlay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverlaySearch {
    /// What is searched for.
    pub query: String,
    /// Whether the person is still typing it.
    pub typing: bool,
}

impl Overlay {
    /// The lines `query` is found in, ignoring case unless it holds a
    /// capital, as the transcript's search finds.
    #[must_use]
    pub fn found(&self) -> Vec<usize> {
        let Some(search) = self.search.as_ref().filter(|s| !s.query.is_empty()) else {
            return Vec::new();
        };
        let exact = search.query.chars().any(char::is_uppercase);
        let query = if exact {
            search.query.clone()
        } else {
            search.query.to_lowercase()
        };
        self.lines
            .iter()
            .enumerate()
            .filter(|(_, line)| {
                if exact {
                    line.contains(&query)
                } else {
                    line.to_lowercase().contains(&query)
                }
            })
            .map(|(at, _)| at)
            .collect()
    }
}

/// What a row of the panel is, for a click and the arrows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelRow {
    /// A question's first row.
    Question(usize),
    /// One answer of the selected approval.
    Answer(usize, ApprovalAnswer),
    /// Any other row.
    Other,
}

/// What the client holds of the panel and its answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Panel {
    /// Whether the person opened it: shown beside the transcript, or over
    /// its foot on a terminal too narrow for that, while a question waits;
    /// folded to one line otherwise.
    pub open: bool,
    /// The question selected, an index into the questions.
    pub selected: usize,
    /// The answer selected within it, by the arrows; `None` its question.
    pub answer: Option<ApprovalAnswer>,
    /// The approval a `policy` answer is asked again for.
    pub confirm: Option<oath_core::ids::ApprovalRequestId>,
}

impl ClientState {
    /// Whether the panel is shown: opened, with a question waiting.
    #[must_use]
    pub fn panel_shown(&self) -> bool {
        self.panel.open && !self.questions.items.is_empty()
    }

    /// Where the panel stands while it is shown: beside the transcript
    /// where the terminal is wide enough, else over the transcript's foot.
    #[must_use]
    pub fn panel_area(&self) -> Option<Rect> {
        let areas = self.areas();
        if areas.too_small {
            return None;
        }
        if areas.panel.is_some() {
            return areas.panel;
        }
        if !self.panel_shown() {
            return None;
        }
        // Above the held prompt's row, which stands above the input box.
        let mut transcript = areas.transcript;
        if self.held.is_some() {
            transcript.height = transcript.height.saturating_sub(1);
        }
        let width = usize::from(transcript.width.saturating_sub(2)).max(1);
        let wanted = u16::try_from(self.panel_rows(width).len() + 2).unwrap_or(u16::MAX);
        let height = wanted.min(transcript.height).max(3.min(transcript.height));
        Some(Rect::new(
            transcript.x,
            transcript.y + transcript.height - height,
            transcript.width,
            height,
        ))
    }

    /// The row the folded panel's line stands on, and what it says: the
    /// row beneath the transcript, which gives it up while a question waits
    /// and the panel is folded ([`ClientState::areas`]).
    #[must_use]
    pub fn panel_bar(&self) -> Option<(Rect, String)> {
        let areas = self.areas();
        let count = self.questions.items.len();
        if areas.too_small || count == 0 || self.panel_shown() {
            return None;
        }
        let transcript = areas.transcript;
        let row = transcript.y + transcript.height;
        if row >= areas.input.y {
            return None;
        }
        let text = format!(
            " {} {} waiting: Ctrl-Q or a click opens the questions ",
            self.theme.theme().marks.folded,
            if count == 1 {
                "1 question".to_owned()
            } else {
                format!("{count} questions")
            }
        );
        Some((Rect::new(transcript.x, row, transcript.width, 1), text))
    }

    /// The panel's rows at `width`, each with what it is: every question
    /// oldest first, the selected one opened.
    #[must_use]
    pub fn panel_rows(&self, width: usize) -> Vec<(PanelRow, String)> {
        let mut rows = Vec::new();
        let push = |row: PanelRow, text: &str, rows: &mut Vec<(PanelRow, String)>| {
            for (index, (_, piece)) in wrap(&super::state::drawable(text), width)
                .into_iter()
                .enumerate()
            {
                rows.push((if index == 0 { row } else { PanelRow::Other }, piece));
            }
        };
        if self.questions.items.is_empty() {
            push(PanelRow::Other, "no question waits", &mut rows);
            return rows;
        }
        for (index, question) in self.questions.items.iter().enumerate() {
            let opened = index == self.panel.selected;
            match question {
                Question::Approval(approval) => {
                    push(
                        PanelRow::Question(index),
                        &format!(
                            "? {}: {} (…{})",
                            approval.capability,
                            approval.reason,
                            short_form(&approval.id)
                        ),
                        &mut rows,
                    );
                    if !opened {
                        continue;
                    }
                    let offered: Vec<ApprovalAnswer> = if approval.reach.is_empty() {
                        vec![ApprovalAnswer::Denied]
                    } else {
                        approval.reach.iter().map(|reach| reach.answer).collect()
                    };
                    for answer in &offered {
                        let reach = approval.reach.iter().find(|r| r.answer == *answer);
                        let words = reach
                            .filter(|reach| reach.lasts.is_some())
                            .map(|reach| reach_words(&approval.capability, reach))
                            .unwrap_or_default();
                        push(
                            PanelRow::Answer(index, *answer),
                            format!(
                                "  {}  {:<8} {words}",
                                answer_letter(*answer),
                                answer_word(*answer)
                            )
                            .trim_end(),
                            &mut rows,
                        );
                    }
                    if approval.reach.is_empty() {
                        push(
                            PanelRow::Other,
                            "  the host did not say what the other answers would allow",
                            &mut rows,
                        );
                    }
                    if self.panel.confirm == Some(approval.id) {
                        push(
                            PanelRow::Other,
                            "  a standing rule for you: `p` again makes it, Esc keeps it \
                             unanswered",
                            &mut rows,
                        );
                    } else if let Some(sent) = approval.sent {
                        push(
                            PanelRow::Other,
                            &format!("  sent {}; the host has yet to say", answer_word(sent)),
                            &mut rows,
                        );
                    } else {
                        let letters: Vec<String> = offered
                            .iter()
                            .map(|answer| answer_letter(*answer).to_string())
                            .collect();
                        push(
                            PanelRow::Other,
                            &format!("  {} to answer, Enter for all it sends", letters.join(" ")),
                            &mut rows,
                        );
                    }
                }
                Question::Asked(asked) => {
                    let choices = if asked.choices.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", asked.choices.join(" / "))
                    };
                    push(
                        PanelRow::Question(index),
                        &format!("? {}{choices} (…{})", asked.question, short_form(&asked.id)),
                        &mut rows,
                    );
                    if opened {
                        push(
                            PanelRow::Other,
                            if asked.sent {
                                "  answered; the host has yet to say"
                            } else if self.answering == Some(asked.id) {
                                "  your next Enter in the input box answers it; Esc there \
                                 keeps it unanswered"
                            } else {
                                "  Enter to answer it in the input box; `d` if you would rather \
                                 not say"
                            },
                            &mut rows,
                        );
                    }
                }
                Question::SignIn(sign_in) => {
                    let named = sign_in
                        .integration
                        .clone()
                        .unwrap_or_else(|| sign_in.integration_id.to_string());
                    push(
                        PanelRow::Question(index),
                        &format!(
                            "sign in to {named}{}",
                            sign_in
                                .tool
                                .as_deref()
                                .map(|tool| format!(", for {tool}"))
                                .unwrap_or_default()
                        ),
                        &mut rows,
                    );
                    if opened {
                        push(
                            PanelRow::Other,
                            "  Enter signs in, as `:signin` does; `d` declines",
                            &mut rows,
                        );
                    }
                }
            }
        }
        rows
    }

    /// A question arrived or left: one arriving leaves the panel as it was,
    /// folded until the person opens it, and the focus where it was; the
    /// panel folds once none waits, giving the focus back to the input box.
    pub(crate) fn questions_changed(&mut self, _arrived: bool) {
        if self.questions.items.is_empty() {
            self.panel.open = false;
            self.panel.confirm = None;
            // Nothing left to answer: the person's next keys are a prompt.
            if self.focus == Focus::Panel {
                self.focus = Focus::Input;
            }
        }
        self.panel.selected = self
            .panel
            .selected
            .min(self.questions.items.len().saturating_sub(1));
        if self
            .panel
            .confirm
            .is_some_and(|id| self.questions.approval(id).is_none())
        {
            self.panel.confirm = None;
        }
        if self
            .answering
            .is_some_and(|id| self.questions.asked(id).is_none())
        {
            self.answering = None;
        }
        if self.focus == Focus::Panel && self.panel_area().is_none() {
            self.focus = Focus::Input;
        }
    }

    /// Ctrl-Q: the panel opened and focused.
    pub(crate) fn open_questions(&mut self) {
        if self.questions.items.is_empty() {
            self.say("no question waits".to_owned());
            return;
        }
        // Again, with the panel shown and moved to, it folds.
        if self.panel_shown() && self.focus == Focus::Panel {
            self.panel_fold();
            return;
        }
        self.panel.open = true;
        if self.panel_area().is_some() {
            self.focus = Focus::Panel;
        }
    }

    /// The panel folded to its line, the input box given the focus.
    pub(crate) fn panel_fold(&mut self) {
        self.panel.open = false;
        self.panel.confirm = None;
        if self.focus == Focus::Panel {
            self.focus = Focus::Input;
        }
    }

    /// Up or Down in the panel: the question or answer above or below.
    pub(crate) fn panel_move(&mut self, down: bool) {
        let width = self
            .panel_area()
            .map_or(1, |area| usize::from(area.width.saturating_sub(2)).max(1));
        let selectable: Vec<(usize, Option<ApprovalAnswer>)> = self
            .panel_rows(width)
            .into_iter()
            .filter_map(|(row, _)| match row {
                PanelRow::Question(index) => Some((index, None)),
                PanelRow::Answer(index, answer) => Some((index, Some(answer))),
                PanelRow::Other => None,
            })
            .collect();
        let here = selectable
            .iter()
            .position(|(index, answer)| {
                *index == self.panel.selected && *answer == self.panel.answer
            })
            .unwrap_or(0);
        let next = if down {
            (here + 1).min(selectable.len().saturating_sub(1))
        } else {
            here.saturating_sub(1)
        };
        if let Some((index, answer)) = selectable.get(next) {
            if *index != self.panel.selected {
                self.panel.confirm = None;
            }
            self.panel.selected = *index;
            self.panel.answer = *answer;
        }
    }

    /// Enter in the panel: the answer selected given, or the question
    /// acted on.
    pub(crate) fn panel_enter(&mut self) -> Vec<Effect> {
        if let Some(answer) = self.panel.answer {
            return self.answer_selected(answer);
        }
        match self.questions.items.get(self.panel.selected).cloned() {
            Some(Question::Approval(approval)) => {
                vec![Effect::Send(format!(":show approval {}", approval.id))]
            }
            Some(Question::Asked(asked)) => {
                if asked.sent {
                    self.say("answered already; the host has yet to say".to_owned());
                    return Vec::new();
                }
                // The input box turned to its answer, only now the person
                // chose it.
                self.answering = Some(asked.id);
                self.focus = Focus::Input;
                Vec::new()
            }
            Some(Question::SignIn(sign_in)) => {
                vec![Effect::Send(format!(":signin {}", sign_in.integration_id))]
            }
            None => Vec::new(),
        }
    }

    /// An answer's letter in the panel, or Enter on an answer, for the
    /// selected question: an approval answered with it, a `policy`
    /// answer only on its second `p`; `d` declines a sign-in, and the agent's own question.
    pub(crate) fn answer_selected(&mut self, answer: ApprovalAnswer) -> Vec<Effect> {
        match self.questions.items.get(self.panel.selected).cloned() {
            Some(Question::Approval(approval)) => {
                let confirmed = self.panel.confirm == Some(approval.id);
                self.answer_approval(approval.id, answer, confirmed)
            }
            Some(Question::SignIn(sign_in)) if answer == ApprovalAnswer::Denied => {
                vec![Effect::Send(format!(":decline {}", sign_in.integration_id))]
            }
            Some(Question::SignIn(_)) => {
                self.say("Enter signs in, `d` declines".to_owned());
                Vec::new()
            }
            Some(Question::Asked(asked)) if answer == ApprovalAnswer::Denied && !asked.sent => {
                vec![Effect::Send(format!(":decline {}", asked.id))]
            }
            Some(Question::Asked(_)) => {
                self.say(
                    "Enter answers it in the input box, `d` says you would rather not".to_owned(),
                );
                Vec::new()
            }
            None => Vec::new(),
        }
    }

    /// Answer the approval `id` with `answer`: one whose reach the host did
    /// not give refused, `deny` excepted; a `policy` answer first asked
    /// again in the panel, and sent once `confirmed`.
    pub(crate) fn answer_approval(
        &mut self,
        id: oath_core::ids::ApprovalRequestId,
        answer: ApprovalAnswer,
        confirmed: bool,
    ) -> Vec<Effect> {
        let reach = self
            .questions
            .approval(id)
            .map(|approval| approval.reach.clone())
            .unwrap_or_default();
        if !answerable(&reach, answer) {
            self.say(format!(
                "{} is not offered for this approval: the host did not say what it would allow",
                answer_word(answer)
            ));
            return Vec::new();
        }
        if answer == ApprovalAnswer::AllowedPolicy && !confirmed {
            // Asked once more, in the panel, before it is sent.
            self.panel.confirm = Some(id);
            if let Some(index) = self.questions.items.iter().position(
                |question| matches!(question, Question::Approval(approval) if approval.id == id),
            ) {
                self.panel.selected = index;
            }
            self.panel.open = true;
            if self.panel_area().is_some() {
                self.focus = Focus::Panel;
            }
            return Vec::new();
        }
        self.panel.confirm = None;
        self.questions.sent_approval(id, answer);
        let yes = if answer == ApprovalAnswer::AllowedPolicy {
            " yes"
        } else {
            ""
        };
        vec![Effect::Send(format!(
            ":a {id} {}{yes}",
            answer_letter(answer)
        ))]
    }

    /// `:a [<approval>] <answer> [yes]` typed in the input box: answered
    /// as the panel answers, a `policy` answer without `yes` asked again in
    /// the panel.
    pub(crate) fn answer_typed(&mut self, rest: &str) -> Vec<Effect> {
        let mut words: Vec<&str> = rest.split_whitespace().collect();
        let confirmed = words.last() == Some(&"yes");
        if confirmed {
            words.pop();
        }
        let (written, answer) = match words.as_slice() {
            [answer] => (None, *answer),
            [approval, answer] => (Some(*approval), *answer),
            _ => {
                self.say(
                    "write `:a [<approval>] <d|o|t|s|p>`: deny, once, task, session or policy"
                        .to_owned(),
                );
                return Vec::new();
            }
        };
        let Some(answer) = crate::render::answer_named(answer) else {
            self.say(format!("{answer} is no answer: d, o, t, s or p"));
            return Vec::new();
        };
        match crate::questions::approval_named(&self.questions, written) {
            Ok(id) => self.answer_approval(id, answer, confirmed),
            Err(why) => {
                self.say(format!("not answered: {why}"));
                Vec::new()
            }
        }
    }

    /// Esc with the panel focused: a `policy` answer's second question
    /// withdrawn, else the focus back to the input box and the overlay
    /// closed.
    pub(crate) fn panel_close(&mut self) {
        if self.panel.confirm.take().is_some() {
            return;
        }
        self.panel_fold();
        self.focus = Focus::Input;
    }

    /// A click on the panel at `row` of it: the question there selected, or
    /// the answer there given.
    pub(crate) fn panel_click(&mut self, row: usize) -> Vec<Effect> {
        let Some(area) = self.panel_area() else {
            return Vec::new();
        };
        self.focus = Focus::Panel;
        let width = usize::from(area.width.saturating_sub(2)).max(1);
        match self.panel_rows(width).get(row).map(|(row, _)| *row) {
            Some(PanelRow::Question(index)) => {
                if index != self.panel.selected {
                    self.panel.confirm = None;
                }
                self.panel.selected = index;
                self.panel.answer = None;
                Vec::new()
            }
            Some(PanelRow::Answer(index, answer)) => {
                self.panel.selected = index;
                self.panel.answer = Some(answer);
                self.answer_selected(answer)
            }
            _ => Vec::new(),
        }
    }

    /// The prompt held while a question waited, sent once a turn has ended
    /// and nothing waits.
    pub(crate) fn release_held(&mut self) -> Vec<Effect> {
        if self.held.is_some() && self.turn_ended_since_held && !self.questions.waiting() {
            self.turn_ended_since_held = false;
            if let Some(held) = self.held.take() {
                self.say("the held prompt is sent".to_owned());
                return vec![Effect::Send(held)];
            }
        }
        Vec::new()
    }

    /// How many of an overlay's lines are seen at once.
    pub(crate) fn overlay_rows(&self) -> usize {
        usize::from(self.areas().transcript.height.saturating_sub(2)).max(1)
    }

    /// `more` of what a program prints: a view of it, or added to the one that is open, which
    /// stays where its person has it.
    pub(crate) fn follow(&mut self, more: crate::kept::Followed) {
        use super::state::drawable;
        if let Some(open) = more.open {
            self.overlay = Some(Overlay {
                title: more.title,
                lines: Vec::new(),
                top: 0,
                search: None,
                follows: Some(Follows {
                    number: more.number,
                    at_end: true,
                    unfinished: false,
                    open,
                }),
            });
        }
        let rows = self.overlay_rows();
        let Some(overlay) = self.overlay.as_mut() else {
            return;
        };
        let Some(follows) = overlay
            .follows
            .as_mut()
            .filter(|one| one.number == more.number)
        else {
            return;
        };
        if std::mem::take(&mut follows.unfinished) {
            overlay.lines.pop();
        }
        overlay
            .lines
            .extend(more.lines.iter().map(|line| drawable(line)));
        if let Some(line) = &more.unfinished {
            overlay.lines.push(drawable(line));
            follows.unfinished = true;
        }
        let over = overlay.lines.len().saturating_sub(FOLLOWED_LINES);
        overlay.lines.drain(..over);
        overlay.top = if follows.at_end {
            overlay.lines.len().saturating_sub(rows)
        } else {
            overlay.top.saturating_sub(over)
        };
    }

    /// A key while an overlay is open, which takes every key: scrolled,
    /// searched as the transcript is, closed by Esc or `q`.
    pub(crate) fn overlay_key(&mut self, key: crossterm::event::KeyEvent) {
        use crossterm::event::{KeyCode, KeyModifiers};
        let page = usize::from(self.areas().transcript.height.saturating_sub(3)).max(1);
        let rows = self.overlay_rows();
        let Some(overlay) = &mut self.overlay else {
            return;
        };
        // One that follows a program is not scrolled past what it shows.
        let last = match overlay.follows {
            Some(_) => overlay.lines.len().saturating_sub(rows),
            None => overlay.lines.len().saturating_sub(1),
        };
        if let Some(search) = overlay.search.as_mut().filter(|s| s.typing) {
            match key.code {
                KeyCode::Esc => overlay.search = None,
                KeyCode::Enter => search.typing = false,
                KeyCode::Backspace => {
                    search.query.pop();
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    search.query.push(c);
                }
                _ => {}
            }
            if let Some(&first) = overlay.found().first() {
                overlay.top = first;
                // What was looked for stays where it was found.
                if let Some(follows) = &mut overlay.follows {
                    follows.at_end = false;
                }
            }
            return;
        }
        match key.code {
            KeyCode::Esc if overlay.search.is_some() => overlay.search = None,
            KeyCode::Esc | KeyCode::Char('q') => self.overlay = None,
            KeyCode::Up => overlay.top = overlay.top.saturating_sub(1),
            KeyCode::Down => overlay.top = (overlay.top + 1).min(last),
            KeyCode::PageUp => overlay.top = overlay.top.saturating_sub(page),
            KeyCode::PageDown => overlay.top = (overlay.top + page).min(last),
            KeyCode::Home => overlay.top = 0,
            KeyCode::End => overlay.top = last,
            KeyCode::Char('/') => {
                overlay.search = Some(OverlaySearch {
                    query: String::new(),
                    typing: true,
                });
            }
            KeyCode::Char(c @ ('n' | 'N')) => {
                let found = overlay.found();
                let next = if c == 'n' {
                    found.iter().find(|at| **at > overlay.top).or(found.first())
                } else {
                    found
                        .iter()
                        .rev()
                        .find(|at| **at < overlay.top)
                        .or(found.last())
                };
                if let Some(next) = next {
                    overlay.top = *next;
                }
            }
            _ => {}
        }
        if let Some(overlay) = &mut self.overlay
            && let Some(follows) = &mut overlay.follows
        {
            follows.at_end = overlay.top >= last;
        }
    }
}
