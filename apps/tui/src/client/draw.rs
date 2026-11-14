//! Drawing the client: a pure function of its state.
//!
//! [`draw`] reads a [`ClientState`] and writes a frame; it reads nothing
//! else, so a test renders it into Ratatui's `TestBackend` and compares the
//! screen held in the test. Colour is the sixteen a terminal over SSH and
//! inside `tmux` has, and none at all when the settings say so, a
//! selection and a match then told apart by reversed and underlined text.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use super::layout::TOO_SMALL;
use super::state::{ClientState, Focus, Kind, Row};

/// Draw `state` into `frame`.
pub fn draw(frame: &mut Frame<'_>, state: &ClientState) {
    let areas = state.areas();
    if areas.too_small {
        // Nothing is lost: the state goes on, and the next resize draws
        // it.
        frame.render_widget(Paragraph::new(TOO_SMALL), frame.area());
        return;
    }
    transcript(frame, state, areas.transcript);
    held(frame, state, areas.transcript);
    folded_panel(frame, state);
    if let Some(area) = state.panel_area() {
        panel(frame, state, area, areas.panel.is_some());
    }
    recall(frame, state, areas.transcript);
    help(frame, state, areas.transcript);
    overlay(frame, state, areas.transcript);
    input(frame, state, areas.input, areas.full);
    status(frame, state, areas.status, areas.full);
}

/// The style of a pane's border: bold while it has the focus.
fn focused(state: &ClientState, pane: Focus) -> Style {
    if state.focus == pane {
        Style::new().add_modifier(Modifier::BOLD)
    } else {
        Style::new()
    }
}

/// How a message of `kind` is drawn.
fn kind_style(state: &ClientState, kind: Kind) -> Style {
    let colour = |style: Style, colour: Color| {
        if state.look.color {
            style.fg(colour)
        } else {
            style
        }
    };
    match kind {
        Kind::Prompt => colour(Style::new().add_modifier(Modifier::BOLD), Color::Cyan),
        Kind::Answer => Style::new(),
        Kind::Streaming => Style::new().add_modifier(Modifier::ITALIC),
        Kind::Tool => colour(Style::new(), Color::Blue),
        Kind::Turn => colour(Style::new(), Color::Green),
        Kind::Failure => colour(Style::new().add_modifier(Modifier::BOLD), Color::Red),
        Kind::Event => colour(Style::new(), Color::Magenta),
        Kind::Note | Kind::Snapshot => Style::new().add_modifier(Modifier::DIM),
    }
}

/// How a row of a tool call's block is drawn: its head as a call's, red
/// where the call failed, and what it returned beneath as plain text;
/// `None` for a message that is no call.
fn call_style(state: &ClientState, message: &super::state::Message, line: usize) -> Option<Style> {
    let fold = message.fold.as_ref()?;
    Some(match (line, fold.failed()) {
        (0, true) if state.look.color => Style::new().fg(Color::Red),
        (0, true) => Style::new().add_modifier(Modifier::BOLD),
        (0, false) => kind_style(state, Kind::Tool),
        _ => Style::new(),
    })
}

/// The style of a search's match, the current one bolder.
fn match_style(state: &ClientState, current: bool) -> Style {
    let style = if state.look.color {
        Style::new().bg(Color::Yellow).fg(Color::Black)
    } else {
        Style::new().add_modifier(Modifier::REVERSED | Modifier::UNDERLINED)
    };
    if current {
        style.add_modifier(Modifier::BOLD)
    } else {
        style
    }
}

/// The rows of the transcript the view shows, top first.
#[must_use]
pub fn visible_rows(state: &ClientState, area: Rect) -> Vec<Row> {
    let rows = state.rows(usize::from(area.width).max(1));
    let height = usize::from(area.height);
    let top = rows.len().saturating_sub(height + state.offset);
    rows.into_iter().skip(top).take(height).collect()
}

fn transcript(frame: &mut Frame<'_>, state: &ClientState, area: Rect) {
    let rows = visible_rows(state, area);
    let search = state.search.as_ref();
    let current = search.and_then(|s| s.current.and_then(|i| s.matches.get(i).copied()));
    let lines: Vec<Line<'_>> = rows
        .iter()
        .map(|row| {
            let message = &state.messages[row.message];
            let mut base = call_style(state, message, row.line)
                .unwrap_or_else(|| kind_style(state, message.kind));
            if state.selected == Some(row.message) && state.focus == Focus::Transcript {
                base = base.add_modifier(Modifier::REVERSED);
            }
            let chars: Vec<char> = row.text.chars().collect();
            // Each character's style: the message's, or a match's.
            let mut spans: Vec<Span<'_>> = Vec::new();
            let mut piece = String::new();
            let mut piece_style = base;
            for (offset, c) in chars.iter().enumerate() {
                let at = row.start + offset;
                let style = search
                    .and_then(|s| {
                        s.matches.iter().find(|m| {
                            m.message == row.message
                                && m.line == row.line
                                && m.start <= at
                                && at < m.start + m.len
                        })
                    })
                    .map_or(base, |m| match_style(state, Some(*m) == current));
                if style != piece_style && !piece.is_empty() {
                    spans.push(Span::styled(std::mem::take(&mut piece), piece_style));
                }
                piece_style = style;
                piece.push(*c);
            }
            if !piece.is_empty() {
                spans.push(Span::styled(piece, piece_style));
            }
            Line::from(spans).style(base)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
    // Output arriving while the view stands above the end is counted, not
    // followed.
    if state.offset > 0 && state.new_below > 0 && area.height > 0 {
        let marker = format!(" {} new below: End ", state.new_below);
        let width = u16::try_from(marker.chars().count())
            .unwrap_or(u16::MAX)
            .min(area.width);
        let at = Rect::new(
            area.x + area.width - width,
            area.y + area.height - 1,
            width,
            1,
        );
        frame.render_widget(
            Paragraph::new(marker).style(Style::new().add_modifier(Modifier::REVERSED)),
            at,
        );
    }
}

/// The questions panel: beside the transcript, a left border titled with how
/// many wait; over its foot, a box of its own. Every question oldest first, the
/// selected one opened with its answers, the selected row reversed while the
/// panel has the focus.
fn panel(frame: &mut Frame<'_>, state: &ClientState, area: Rect, beside: bool) {
    let count = state.questions.items.len();
    let title = format!(
        " {} questions: {count} waiting; Esc folds ",
        super::state::OPENED
    );
    let block = if beside {
        Block::new().borders(Borders::LEFT)
    } else {
        Block::bordered()
    }
    .title(title)
    .border_style(focused(state, Focus::Panel));
    let inner = block.inner(area);
    let width = usize::from(inner.width).max(1);
    let lit = state.focus == Focus::Panel;
    let lines: Vec<Line<'_>> = state
        .panel_rows(width)
        .into_iter()
        .take(usize::from(inner.height))
        .map(|(row, text)| {
            let chosen = match row {
                super::panel::PanelRow::Question(index) => {
                    index == state.panel.selected && state.panel.answer.is_none()
                }
                super::panel::PanelRow::Answer(index, answer) => {
                    index == state.panel.selected && state.panel.answer == Some(answer)
                }
                super::panel::PanelRow::Other => false,
            };
            let style = if lit && chosen {
                Style::new().add_modifier(Modifier::REVERSED)
            } else {
                Style::new()
            };
            Line::from(Span::styled(text, style))
        })
        .collect();
    if !beside {
        frame.render_widget(Clear, area);
    }
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// The questions panel folded to its line, at the transcript's foot, while
/// a question waits.
fn folded_panel(frame: &mut Frame<'_>, state: &ClientState) {
    let Some((at, text)) = state.panel_bar() else {
        return;
    };
    frame.render_widget(Clear, at);
    let style = if state.look.color {
        Style::new().fg(Color::Black).bg(Color::Yellow)
    } else {
        Style::new().add_modifier(Modifier::REVERSED)
    };
    frame.render_widget(Paragraph::new(text).style(style), at);
}

/// The prompt held while a question waits, on the transcript's last row,
/// above the input box.
fn held(frame: &mut Frame<'_>, state: &ClientState, area: Rect) {
    let Some(held) = &state.held else {
        return;
    };
    if area.height == 0 {
        return;
    }
    let first = super::state::drawable(held.lines().next().unwrap_or(""));
    let text = format!(" held until the turn ends: {first}; `:drop` discards it ");
    let at = Rect::new(area.x, area.y + area.height - 1, area.width, 1);
    frame.render_widget(Clear, at);
    frame.render_widget(
        Paragraph::new(text).style(Style::new().add_modifier(Modifier::REVERSED)),
        at,
    );
}

/// An overlay a command opened, over the transcript: its lines from the
/// first shown, a search's matches underlined.
fn overlay(frame: &mut Frame<'_>, state: &ClientState, area: Rect) {
    let Some(overlay) = &state.overlay else {
        return;
    };
    let found = overlay.found();
    let search = overlay.search.as_ref().map(|search| {
        if search.typing {
            format!("  /{}", search.query)
        } else {
            format!("  {} found: n, N", found.len())
        }
    });
    let block = Block::bordered().title(format!(
        " {}{}; Esc closes, / searches ",
        overlay.title,
        search.unwrap_or_default()
    ));
    let lines: Vec<Line<'_>> = overlay
        .lines
        .iter()
        .enumerate()
        .skip(overlay.top)
        .map(|(at, line)| {
            let style = if found.contains(&at) {
                Style::new().add_modifier(Modifier::UNDERLINED)
            } else {
                Style::new()
            };
            Line::from(Span::styled(line.clone(), style))
        })
        .collect();
    frame.render_widget(Clear, area);
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// The input box: the buffer's rows wrapped at the box's width, scrolled
/// so the cursor's row shows, and the cursor where it stands; below the
/// full layout one line, the cursor's row behind `> `.
fn input(frame: &mut Frame<'_>, state: &ClientState, area: Rect, full: bool) {
    let inner = if full {
        let title = match state.answering.and_then(|id| state.questions.asked(id)) {
            // Turned to the agent's question the person chose.
            Some(asked) => format!(
                " your answer to: {}; Esc for a prompt ",
                super::state::drawable(&asked.question).replace('\n', " ")
            ),
            None if state.session.is_some() => " prompt ".to_owned(),
            None => " your first prompt starts a session ".to_owned(),
        };
        let block = Block::bordered()
            .title(title)
            .border_style(focused(state, Focus::Input));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        inner
    } else {
        area
    };
    let prefix = if full { "" } else { "> " };
    let width = usize::from(inner.width).saturating_sub(prefix.chars().count());
    let drawn = state.input.drawn(width);
    let height = usize::from(inner.height).max(1);
    let (row, column) = drawn.cursor;
    let top = (row + 1).saturating_sub(height);
    let lines: Vec<Line<'_>> = drawn
        .rows
        .iter()
        .skip(top)
        .take(height)
        .map(|text| Line::from(format!("{prefix}{text}")))
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
    if state.focus == Focus::Input
        && state.search.as_ref().is_none_or(|s| !s.typing)
        && state.recall.is_none()
        && state.help.is_none()
        && state.overlay.is_none()
    {
        let x = inner.x
            + u16::try_from(column + prefix.chars().count())
                .unwrap_or(0)
                .min(inner.width.saturating_sub(1));
        let y = inner.y + u16::try_from(row - top).unwrap_or(0);
        frame.set_cursor_position((x, y));
    }
}

/// The history's search, over the transcript's foot: the query, and the
/// latest prompts it finds, the picked one reversed.
fn recall(frame: &mut Frame<'_>, state: &ClientState, area: Rect) {
    let Some(recall) = &state.recall else {
        return;
    };
    let found = state.recalled();
    let shown = usize::from(area.height.saturating_sub(2)).clamp(1, 6);
    let height = u16::try_from(shown + 2)
        .unwrap_or(u16::MAX)
        .min(area.height);
    let at = Rect::new(area.x, area.y + area.height - height, area.width, height);
    let count = if found.is_empty() {
        "no match".to_owned()
    } else {
        format!("{} of {}", recall.picked + 1, found.len())
    };
    let block = Block::bordered().title(format!(
        " history: {}  {count}; Enter takes, Esc closes ",
        oath_core::text::reveal(&recall.query)
    ));
    let lines: Vec<Line<'_>> = found
        .iter()
        .enumerate()
        .skip(recall.picked.saturating_sub(shown - 1))
        .take(shown)
        .map(|(index, entry)| {
            let text = super::state::drawable(&state.history[*entry]).replace('\n', "↵");
            let style = if index == recall.picked {
                Style::new().add_modifier(Modifier::REVERSED)
            } else {
                Style::new()
            };
            Line::from(Span::styled(text, style))
        })
        .collect();
    frame.render_widget(Clear, at);
    frame.render_widget(Paragraph::new(lines).block(block), at);
}

/// The keys' overlay, over the transcript: every binding of the one
/// table, scrolled.
fn help(frame: &mut Frame<'_>, state: &ClientState, area: Rect) {
    let Some(top) = state.help else {
        return;
    };
    let lines: Vec<Line<'_>> = ClientState::help_lines(state.help_width())
        .into_iter()
        .skip(top)
        .map(Line::from)
        .collect();
    let block = Block::bordered().title(" keys ");
    frame.render_widget(Clear, area);
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// The status bar: the session's short id and folder, the turn's state, the
/// session's usage and cost and the context's fill at its left, the fill drawn
/// as a warning from 80% and an alarm from 95%; the search, a notice, a
/// change's "restart to apply" or the focus's keys at its right. Short of room,
/// the cost goes first, then the folder.
fn status(frame: &mut Frame<'_>, state: &ClientState, area: Rect, full: bool) {
    let width = usize::from(area.width);
    let (left, fill, right) = status_parts(state, full, width);
    let right_width = right.chars().count().min(width);
    let left_room = width.saturating_sub(right_width + usize::from(right_width > 0));
    let left: String = left.chars().take(left_room).collect();
    let fill_room = left_room.saturating_sub(left.chars().count());
    let fill = fill
        .map(|(text, level)| {
            (
                format!("  {text}")
                    .chars()
                    .take(fill_room)
                    .collect::<String>(),
                level,
            )
        })
        .filter(|(text, _)| !text.is_empty());
    let used = left.chars().count() + fill.as_ref().map_or(0, |(text, _)| text.chars().count());
    let gap = width.saturating_sub(used + right_width);
    let right: String = right.chars().take(right_width).collect();
    let base = Style::new().add_modifier(Modifier::REVERSED);
    let mut spans = vec![Span::styled(left, base)];
    if let Some((text, level)) = fill {
        spans.push(Span::styled(text, fill_style(state, level, base)));
    }
    spans.push(Span::styled(format!("{}{right}", " ".repeat(gap)), base));
    frame.render_widget(Paragraph::new(Line::from(spans)).style(base), area);
}

/// How the fill is drawn at `level`: in yellow from a warning and red from
/// an alarm, or with no colour bold and then bold and underlined.
fn fill_style(state: &ClientState, level: super::status::FillLevel, base: Style) -> Style {
    use super::status::FillLevel;
    match (level, state.look.color) {
        (FillLevel::Ordinary, _) => base,
        (FillLevel::Warn, true) => base.fg(Color::Yellow),
        (FillLevel::Alarm, true) => base.fg(Color::Red).add_modifier(Modifier::BOLD),
        (FillLevel::Warn, false) => base.add_modifier(Modifier::BOLD),
        (FillLevel::Alarm, false) => base.add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
    }
}

/// The status bar's words, left and right, the fill among the left's.
#[must_use]
pub fn status_text(state: &ClientState, full: bool) -> (String, String) {
    let (mut left, fill, right) = status_parts(state, full, usize::MAX);
    if let Some((fill, _)) = fill {
        left.push_str("  ");
        left.push_str(&fill);
    }
    (left, right)
}

/// The status bar's left words, its fill and its level, and its right
/// words, within `width` columns: the cost left out first where they do
/// not fit, then the folder; below the full layout both are.
#[must_use]
pub fn status_parts(
    state: &ClientState,
    full: bool,
    width: usize,
) -> (String, Option<(String, super::status::FillLevel)>, String) {
    let right = status_right(state);
    let label = state
        .session_label()
        .unwrap_or_else(|| "no session yet".to_owned());
    let folder = state
        .folder
        .as_ref()
        .filter(|_| full)
        .map(|folder| oath_core::text::reveal(folder).into_owned());
    let turn = state.session.map(|_| {
        state.status.state_words(
            state.questions.items.len(),
            state.turn_running,
            // A cancel asked during this turn, not one before it.
            state
                .cancel_asked_at
                .is_some_and(|at| state.status.started_at.is_none_or(|started| at >= started)),
            state.ticks,
        )
    });
    let fill = state.status.fill_words();
    let room = width.saturating_sub(right.chars().count() + 1);
    let compose = |folder: Option<&str>, cost: bool| {
        let mut left = label.clone();
        for part in [
            folder.map(str::to_owned),
            turn.clone(),
            state.status.usage_words(cost),
        ]
        .into_iter()
        .flatten()
        {
            left.push_str("  ");
            left.push_str(&part);
        }
        left
    };
    let fill_width = fill
        .as_ref()
        .map_or(0, |(text, _)| text.chars().count() + 2);
    let fits = |left: &String| left.chars().count() + fill_width <= room;
    let mut left = compose(folder.as_deref(), full);
    if !fits(&left) {
        left = compose(folder.as_deref(), false);
    }
    if !fits(&left) {
        left = compose(None, false);
    }
    (left, fill, right)
}

/// The status bar's right words.
fn status_right(state: &ClientState) -> String {
    if let Some(search) = &state.search {
        let count = match (search.current, search.matches.len()) {
            (_, 0) if search.query.is_empty() => String::new(),
            (_, 0) => "no match".to_owned(),
            (Some(i), n) => format!("{} of {n}", i + 1),
            (None, n) => format!("{n} matches"),
        };
        if search.typing {
            format!("/{}  {count}", search.query)
        } else {
            format!("{count}: n, N; Esc closes")
        }
    } else if let Some((notice, _)) = &state.notice {
        notice.clone()
    } else if state.pending.is_some() {
        "Ctrl-X: Ctrl-E composes the prompt in your editor".to_owned()
    } else if let Some(restart) = state.status.restart_words() {
        // A change the daemon reports, until the client is restarted.
        restart.to_owned()
    } else if state.focus == Focus::Transcript {
        "Up, Down select; / search; y copy; Esc".to_owned()
    } else if state.focus == Focus::Panel {
        "Up, Down choose; a letter answers; Enter; Esc".to_owned()
    } else if !state.questions.items.is_empty() {
        // A question arriving never takes the focus: the count says it
        // waits.
        format!("{} waiting: Ctrl-Q", state.questions.items.len())
    } else {
        String::new()
    }
}
