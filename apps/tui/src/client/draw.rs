//! Drawing the client: a pure function of its state.
//!
//! [`draw`] reads a [`ClientState`] and writes a frame; it reads nothing
//! else, so a test renders it into Ratatui's `TestBackend` and compares the
//! screen held in the test. Every style is the theme's: an element's, at the
//! depth the client draws at, or `mono`'s with no colour, a selection and a
//! match then told apart by reversed and underlined text. The default theme
//! draws what the client drew before themes, the sixteen colours a terminal
//! over SSH and inside `tmux` has.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::symbols::border;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use super::layout::TOO_SMALL;
use super::state::{ClientState, Focus, GAP_LINE, Kind, LABEL_LINE, Row};
use crate::theme::{BorderKind, Element};

/// The border lines `kind` draws: `none` the border's cells kept as
/// spaces, so nothing moves and a click lands where it did.
const fn border_set(kind: BorderKind) -> border::Set<'static> {
    match kind {
        BorderKind::Plain => border::PLAIN,
        BorderKind::Rounded => border::ROUNDED,
        BorderKind::Double => border::DOUBLE,
        BorderKind::Thick => border::THICK,
        BorderKind::Ascii => border::Set {
            top_left: "+",
            top_right: "+",
            bottom_left: "+",
            bottom_right: "+",
            vertical_left: "|",
            vertical_right: "|",
            horizontal_top: "-",
            horizontal_bottom: "-",
        },
        BorderKind::None => border::EMPTY,
    }
}

/// A block with `borders` in the theme's border lines, its title in the
/// theme's title style over the border's.
fn block(state: &ClientState, borders: Borders) -> Block<'static> {
    Block::new()
        .borders(borders)
        .border_set(border_set(state.theme.theme().marks.border))
        .title_style(state.theme.style(Element::Title))
}

/// `area` emptied of what was drawn beneath it, and painted in the
/// theme's canvas.
fn clear(frame: &mut Frame<'_>, state: &ClientState, area: Rect) {
    frame.render_widget(Clear, area);
    frame.render_widget(Block::new().style(state.theme.style(Element::Base)), area);
}

/// Draw `state` into `frame`.
pub fn draw(frame: &mut Frame<'_>, state: &ClientState) {
    let areas = state.areas();
    if areas.too_small {
        // Nothing is lost: the state goes on, and the next resize draws
        // it.
        frame.render_widget(Paragraph::new(TOO_SMALL), frame.area());
        return;
    }
    // The canvas, in every cell the client draws; the terminal's own
    // colours are never changed.
    frame.render_widget(
        Block::new().style(state.theme.style(Element::Base)),
        frame.area(),
    );
    if let Some(area) = areas.header {
        header(frame, state, area);
    }
    transcript(frame, state, areas.transcript);
    held(frame, state, areas.transcript);
    folded_panel(frame, state);
    if let Some(area) = state.panel_area() {
        panel(frame, state, area, areas.panel.is_some());
    }
    recall(frame, state, areas.transcript);
    picker(frame, state);
    help(frame, state, areas.transcript);
    overlay(frame, state, areas.transcript);
    input(frame, state, areas.input, areas.full);
    status(frame, state, areas.status, areas.full);
}

/// The header: `oath` and the folder at its left, the model the session's route
/// holds and the reasoning level its turns prefer at its right, a column in
/// from either edge as the transcript keeps; the folder cut short from its
/// start where the row is short of room.
fn header(frame: &mut Frame<'_>, state: &ClientState, area: Rect) {
    frame.render_widget(Block::new().style(state.theme.style(Element::Header)), area);
    let area = super::layout::margined(area);
    let width = usize::from(area.width);
    let right = header_right(state);
    let right_width = unicode_width::UnicodeWidthStr::width(right.as_str()).min(width);
    let name = "oath";
    let mut spans = vec![Span::styled(name, state.theme.style(Element::HeaderName))];
    let mut used = name.len();
    if let Some(folder) = state.folder_shown() {
        // Two spaces at least between the folder and the right.
        let room = width.saturating_sub(used + 2 + right_width + 2 * usize::from(right_width > 0));
        if room > 1 {
            spans.push(Span::styled("  ", state.theme.style(Element::Header)));
            let shown = cut_from_start(&folder, room);
            used += 2 + unicode_width::UnicodeWidthStr::width(shown.as_str());
            spans.push(Span::styled(shown, state.theme.style(Element::Header)));
        }
    }
    if right_width > 0 && used + right_width < width {
        spans.push(Span::styled(
            " ".repeat(width - used - right_width),
            state.theme.style(Element::Header),
        ));
        spans.push(Span::styled(right, state.theme.style(Element::Header)));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// The header's right: the model and the reasoning level, a dot between,
/// what is known of them.
#[must_use]
pub fn header_right(state: &ClientState) -> String {
    [
        state
            .status
            .route
            .as_deref()
            .map(|model| oath_core::text::reveal(model).into_owned()),
        state.reasoning.clone(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ")
}

/// `text` within `columns` columns, cut from its start behind `…`: a
/// folder's end is the part a person tells it by.
fn cut_from_start(text: &str, columns: usize) -> String {
    if unicode_width::UnicodeWidthStr::width(text) <= columns {
        return text.to_owned();
    }
    let mut kept: Vec<char> = Vec::new();
    let mut used = 1;
    for c in text.chars().rev() {
        let width = unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
        if used + width > columns {
            break;
        }
        used += width;
        kept.push(c);
    }
    std::iter::once('…').chain(kept.into_iter().rev()).collect()
}

/// The style of a pane's title: the theme's title's, and over it the
/// focused border's while the pane has the focus, so the focused pane's
/// title stands out where its border is none.
fn titled(state: &ClientState, pane: Focus) -> Style {
    let title = state.theme.style(Element::Title);
    if state.focus == pane {
        title.patch(state.theme.style(Element::BorderFocused))
    } else {
        title
    }
}

/// The style of a pane's border: the theme's focused one while it has the
/// focus.
fn focused(state: &ClientState, pane: Focus) -> Style {
    state.theme.style(if state.focus == pane {
        Element::BorderFocused
    } else {
        Element::Border
    })
}

/// How a message of `kind` is drawn.
fn kind_style(state: &ClientState, kind: Kind) -> Style {
    state.theme.style(match kind {
        Kind::Prompt => Element::Prompt,
        Kind::Answer => Element::Answer,
        Kind::Streaming => Element::Streaming,
        Kind::Progress => Element::Progress,
        Kind::Thinking => Element::Thinking,
        Kind::Tool => Element::Tool,
        Kind::Turn => Element::Turn,
        Kind::Failure => Element::Failure,
        Kind::Event => Element::Event,
        Kind::Note | Kind::Snapshot => Element::Note,
        Kind::Banner => Element::Banner,
    })
}

/// How a row of a tool call's block is drawn: its head as a call's, as a
/// failed one's where the call failed, and what it returned beneath as
/// the call's output; `None` for a message that is no call.
fn call_style(state: &ClientState, message: &super::state::Message, line: usize) -> Option<Style> {
    let fold = message.fold.as_ref()?;
    // The head's mark, what it acted on and what it failed with are runs
    // of their own (`Message::element_at`).
    let _ = fold;
    Some(state.theme.style(if line == 0 {
        Element::Tool
    } else {
        Element::ToolOutput
    }))
}

/// The style of a search's match, the current one the theme's own.
fn match_style(state: &ClientState, current: bool) -> Style {
    state.theme.style(if current {
        Element::MatchCurrent
    } else {
        Element::Match
    })
}

/// How a row is drawn before any match: a banner line in its own style, a
/// label in the label's, any other its message's.
fn row_style(state: &ClientState, row: &Row) -> Style {
    if row.line == GAP_LINE {
        return state.theme.style(Element::Base);
    }
    let message = &state.messages[row.message];
    if message.kind == Kind::Banner {
        return state.theme.banner_style(row.line);
    }
    if row.line == LABEL_LINE {
        return state.theme.style(Element::AnswerLabel);
    }
    call_style(state, message, row.line).unwrap_or_else(|| kind_style(state, message.kind))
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
            let selected = state.selected == Some(row.message)
                && state.focus == Focus::Transcript
                && row.line != GAP_LINE;
            let select = |style: Style| {
                if selected {
                    style.patch(state.theme.style(Element::Selection))
                } else {
                    style
                }
            };
            let base = select(row_style(state, row));
            // The rail stands in the indent of each line a call returned,
            // at its fifth column.
            let rail = (message.fold.is_some()
                && row.line > 0
                && row.line != LABEL_LINE
                && row.start == 0
                && !state.theme.theme().marks.rail.is_empty())
            .then_some(4);
            let chars: Vec<char> = row.text.chars().collect();
            // Each character's style: a match's, the rail's, a run's of
            // the message, or the message's own.
            let mut spans: Vec<Span<'_>> = Vec::new();
            if !row.pad.is_empty() {
                let style = message
                    .hang(row.line)
                    .and_then(|hang| hang.element)
                    .map_or(base, |element| select(state.theme.style(element)));
                spans.push(Span::styled(row.pad.clone(), style));
            }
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
                    .map_or_else(
                        || {
                            if rail == Some(offset) {
                                base.patch(state.theme.style(Element::Rail))
                            } else {
                                message
                                    .element_at(row.line, at)
                                    .map_or(base, |element| select(state.theme.style(element)))
                            }
                        },
                        |m| match_style(state, Some(*m) == current),
                    );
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
            Paragraph::new(marker).style(state.theme.style(Element::Marker)),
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
        state.theme.theme().marks.opened
    );
    let block = block(state, if beside { Borders::LEFT } else { Borders::ALL })
        .title(title)
        .title_style(titled(state, Focus::Panel))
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
            let style = state.theme.style(if lit && chosen {
                Element::PanelPicked
            } else {
                Element::Panel
            });
            Line::from(Span::styled(text, style))
        })
        .collect();
    if !beside {
        clear(frame, state, area);
    }
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// The questions panel folded to its line, at the transcript's foot, while
/// a question waits.
fn folded_panel(frame: &mut Frame<'_>, state: &ClientState) {
    let Some((at, text)) = state.panel_bar() else {
        return;
    };
    clear(frame, state, at);
    frame.render_widget(
        Paragraph::new(text).style(state.theme.style(Element::Questions)),
        at,
    );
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
    clear(frame, state, at);
    frame.render_widget(
        Paragraph::new(text).style(state.theme.style(Element::Held)),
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
    let block = block(state, Borders::ALL).title(format!(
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
            let style = state.theme.style(if found.contains(&at) {
                Element::PopupMatch
            } else {
                Element::Popup
            });
            Line::from(Span::styled(line.clone(), style))
        })
        .collect();
    clear(frame, state, area);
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
            None => prompt_title(state),
        };
        let block = block(state, Borders::ALL)
            .title(title)
            .title_style(titled(state, Focus::Input))
            .border_style(focused(state, Focus::Input));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        inner
    } else {
        area
    };
    let marks = &state.theme.theme().marks;
    let prefix = if full {
        marks.input.as_str()
    } else {
        marks.input_short.as_str()
    };
    let prefix_width = unicode_width::UnicodeWidthStr::width(prefix);
    let width = usize::from(inner.width).saturating_sub(prefix_width);
    let drawn = if state.asked.as_ref().is_some_and(|asked| asked.hidden) {
        state.input.unseen().drawn(width)
    } else {
        state.input.drawn(width)
    };
    let height = usize::from(inner.height).max(1);
    let (row, column) = drawn.cursor;
    let top = (row + 1).saturating_sub(height);
    let lines: Vec<Line<'_>> = drawn
        .rows
        .iter()
        .skip(top)
        .take(height)
        .enumerate()
        .map(|(at, text)| {
            // The mark before the first row, and its width of space before
            // the rest, so every row starts in one column.
            let mark = if !full || (at == 0 && top == 0) {
                prefix.to_owned()
            } else {
                " ".repeat(prefix_width)
            };
            Line::from(vec![
                Span::styled(mark, state.theme.style(Element::InputMark)),
                Span::styled(text.clone(), state.theme.style(Element::Input)),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
    if state.focus == Focus::Input
        && state.search.as_ref().is_none_or(|s| !s.typing)
        && state.recall.is_none()
        && state.picker.is_none()
        && state.help.is_none()
        && state.overlay.is_none()
    {
        let x = inner.x
            + u16::try_from(column + prefix_width)
                .unwrap_or(0)
                .min(inner.width.saturating_sub(1));
        let y = inner.y + u16::try_from(row - top).unwrap_or(0);
        frame.set_cursor_position((x, y));
    }
}

/// The input box's title: what it takes for a file, the files that go with the message, or
/// those a paste named.
fn prompt_title(state: &ClientState) -> String {
    if let Some(asked) = &state.asked {
        return if asked.hidden {
            " its password, not shown; Esc leaves the file out ".to_owned()
        } else {
            " y or n; Esc leaves the file out ".to_owned()
        };
    }
    if let Some(offer) = &state.offer {
        return format!(
            " prompt: Tab attaches {} ",
            super::state::drawable(&offer.what)
        );
    }
    match state.with_next.as_slice() {
        [] => " prompt ".to_owned(),
        files => format!(
            " prompt, with {} ",
            super::state::drawable(&files.join(", "))
        ),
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
    let block = block(state, Borders::ALL).title(format!(
        " history: {}  {count}; Enter takes, Esc closes ",
        oath_core::text::reveal(&recall.query)
    ));
    let lines: Vec<Line<'_>> = found
        .iter()
        .enumerate()
        .skip(recall.picked.saturating_sub(shown - 1))
        .take(shown)
        .map(|(index, entry)| {
            let text = super::state::drawable(&state.history[*entry])
                .replace('\n', &state.theme.theme().marks.newline);
            let style = state.theme.style(if index == recall.picked {
                Element::PopupPicked
            } else {
                Element::Popup
            });
            Line::from(Span::styled(text, style))
        })
        .collect();
    clear(frame, state, at);
    frame.render_widget(Paragraph::new(lines).block(block), at);
}

/// A picker over the transcript's foot: what it offers, the one in effect
/// marked, the picked one drawn as a popup's picked row, under a title saying
/// what is typed to narrow them.
fn picker(frame: &mut Frame<'_>, state: &ClientState) {
    let (Some(picker), Some(at)) = (&state.picker, state.picker_area()) else {
        return;
    };
    let shown = picker.shown();
    let rows = state.picker_rows();
    let top = state.picker_top();
    let width = shown
        .iter()
        .map(|at| unicode_width::UnicodeWidthStr::width(picker.choices.items[*at].label.as_str()))
        .max()
        .unwrap_or(0)
        .min(32);
    let mut lines: Vec<Line<'_>> = shown
        .iter()
        .enumerate()
        .skip(top)
        .take(rows)
        .map(|(index, item)| {
            let choice = &picker.choices.items[*item];
            let mark = if choice.current { "● " } else { "  " };
            let pad =
                width.saturating_sub(unicode_width::UnicodeWidthStr::width(choice.label.as_str()));
            let text = format!(
                "{mark}{}{}  {}",
                choice.label,
                " ".repeat(pad),
                choice.detail
            );
            Line::from(Span::styled(
                text,
                state.theme.style(if index == picker.picked {
                    Element::PopupPicked
                } else {
                    Element::Popup
                }),
            ))
        })
        .collect();
    if shown.is_empty() {
        lines.push(Line::from(Span::styled(
            "  nothing matches",
            state.theme.style(Element::Popup),
        )));
    }
    let typed = if picker.filter.is_empty() {
        "type to narrow".to_owned()
    } else {
        format!("/{}", oath_core::text::reveal(&picker.filter))
    };
    let block = block(state, Borders::ALL).title(format!(
        " {}: {typed}; Enter chooses, Esc closes ",
        picker.choices.title
    ));
    clear(frame, state, at);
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
        .map(|line| Line::from(Span::styled(line, state.theme.style(Element::Popup))))
        .collect();
    let block = block(state, Borders::ALL).title(" keys ");
    clear(frame, state, area);
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// The status bar: the session's short id and folder, the turn's state, the
/// session's usage and cost and the context's fill at its left, in the theme's
/// order and each in its style, the fill drawn as a warning from 80% and an
/// alarm from 95%; the search, a notice, a change's "restart to apply" or the
/// focus's keys at its right. Short of room, the cost goes first, then the
/// folder, and what still does not fit is cut at its end.
fn status(frame: &mut Frame<'_>, state: &ClientState, area: Rect, full: bool) {
    // The bar's style over its whole row, a theme's background among it,
    // and its words a column in from either edge, as the transcript keeps.
    frame.render_widget(Block::new().style(state.theme.style(Element::Status)), area);
    let area = if full {
        super::layout::margined(area)
    } else {
        area
    };
    let width = usize::from(area.width);
    let (left, right) = status_parts(state, full, width);
    let right_width = unicode_width::UnicodeWidthStr::width(right.as_str()).min(width);
    let left_room = width.saturating_sub(right_width + usize::from(right_width > 0));
    let base = state.theme.style(Element::Status);
    let mut spans = Vec::new();
    let mut used = 0;
    for (element, text) in left {
        let room = left_room.saturating_sub(used);
        let piece = cut_to(&text, room);
        if piece.is_empty() {
            break;
        }
        used += unicode_width::UnicodeWidthStr::width(piece.as_str());
        spans.push(Span::styled(piece, state.theme.style(element)));
    }
    let gap = width.saturating_sub(used + right_width);
    spans.push(Span::styled(" ".repeat(gap), base));
    spans.push(Span::styled(
        cut_to(&right, right_width),
        state.theme.style(Element::StatusHint),
    ));
    frame.render_widget(Paragraph::new(Line::from(spans)).style(base), area);
}

/// `text` cut to at most `columns` columns.
fn cut_to(text: &str, columns: usize) -> String {
    let mut used = 0;
    text.chars()
        .take_while(|c| {
            used += unicode_width::UnicodeWidthChar::width(*c).unwrap_or(0);
            used <= columns
        })
        .collect()
}

/// The status bar's words, left and right.
#[must_use]
pub fn status_text(state: &ClientState, full: bool) -> (String, String) {
    let (left, right) = status_parts(state, full, usize::MAX);
    (left.into_iter().map(|(_, text)| text).collect(), right)
}

/// Whether the theme's spinner turns: a turn running, nothing waiting on
/// the person, the turn neither held nor paused, and `[shell] animate`
/// not off.
fn spinning(state: &ClientState) -> bool {
    state.themes.animate
        && state.theme.theme().spinner.is_some()
        && state.session.is_some()
        && state.turn_running
        && state.questions.items.is_empty()
        && state.status.held.is_none()
        && !state.status.paused
}

/// Whether a tool call runs: the latest call has not ended.
fn call_running(state: &ClientState) -> bool {
    state
        .messages
        .iter()
        .rev()
        .find_map(|message| message.fold.as_ref())
        .is_some_and(|fold| fold.outcome.is_none())
}

/// The status bar's left parts, each its words and its element, the
/// spaces between them among them, in the theme's order, and its right
/// words, within `width` columns: the cost left out first where they do
/// not fit, then the folder; below the full layout both are. A part that warns
/// is shown wherever the layout leaves it out: the fill from a warning, the
/// turn while a question waits.
#[must_use]
pub fn status_parts(
    state: &ClientState,
    full: bool,
    width: usize,
) -> (Vec<(Element, String)>, String) {
    use super::status::FillLevel;
    use crate::theme::StatusPart;
    let right = status_right(state);
    let theme = state.theme.theme();
    let label = state
        .session_label()
        .unwrap_or_else(|| "no session yet".to_owned());
    let folder = state
        .folder
        .as_ref()
        .filter(|_| full)
        .map(|folder| oath_core::text::reveal(folder).into_owned());
    let turn = state.session.map(|_| {
        let words = state.status.state_words(
            state.questions.items.len(),
            state.turn_running,
            // A cancel asked during this turn, not one before it.
            state
                .cancel_asked_at
                .is_some_and(|at| state.status.started_at.is_none_or(|started| at >= started)),
            state.ticks,
        );
        let mut parts = Vec::new();
        if spinning(state)
            && let Some(frame) = theme.spinner.frame(state.ticks, call_running(state))
        {
            parts.push((Element::Spinner, format!("{frame} ")));
        }
        match theme.spinner.verb(state.ticks).filter(|_| spinning(state)) {
            // The theme's verb after oath's own words, never in their
            // place.
            Some(verb) => parts.push((Element::StatusTurn, format!("{words}: {verb}"))),
            None => parts.push((Element::StatusTurn, words)),
        }
        parts
    });
    // The fill's words in the bar's own style and its bar in the fill's,
    // both in the warning's or the alarm's from a warning.
    let fill = state.status.fill_words().map(|fill| {
        let (words, bar) = match fill.level {
            FillLevel::Ordinary => (Element::Status, Element::StatusFill),
            FillLevel::Warn => (Element::StatusWarn, Element::StatusWarn),
            FillLevel::Alarm => (Element::StatusAlarm, Element::StatusAlarm),
        };
        (
            vec![
                (words, format!("{} ", fill.words)),
                (bar, fill.filled),
                (Element::StatusTrack, fill.track),
            ],
            fill.level != FillLevel::Ordinary,
        )
    });
    let mut order = theme.status.clone();
    if !order.contains(&StatusPart::Turn) && !state.questions.items.is_empty() {
        order.insert(
            usize::from(order.first() == Some(&StatusPart::Session)),
            StatusPart::Turn,
        );
    }
    if !order.contains(&StatusPart::Fill) && fill.as_ref().is_some_and(|(_, warns)| *warns) {
        order.push(StatusPart::Fill);
    }
    let room = width.saturating_sub(unicode_width::UnicodeWidthStr::width(right.as_str()) + 1);
    let compose = |folder: Option<&str>, cost: bool| {
        let mut left: Vec<(Element, String)> = Vec::new();
        for part in &order {
            let pieces: Vec<(Element, String)> = match part {
                StatusPart::Session => vec![(Element::StatusSession, label.clone())],
                StatusPart::Folder => folder
                    .map(|folder| vec![(Element::StatusFolder, folder.to_owned())])
                    .unwrap_or_default(),
                StatusPart::Turn => turn.clone().unwrap_or_default(),
                StatusPart::Usage => state
                    .status
                    .usage_words(cost)
                    .map(|usage| vec![(Element::StatusUsage, usage)])
                    .unwrap_or_default(),
                StatusPart::Fill => fill
                    .as_ref()
                    .map(|(pieces, _)| pieces.clone())
                    .unwrap_or_default(),
            };
            if pieces.is_empty() {
                continue;
            }
            // A quiet dot between the parts.
            if !left.is_empty() {
                left.push((Element::Status, " · ".to_owned()));
            }
            left.extend(pieces);
        }
        left
    };
    let fits = |left: &Vec<(Element, String)>| {
        left.iter()
            .map(|(_, text)| unicode_width::UnicodeWidthStr::width(text.as_str()))
            .sum::<usize>()
            <= room
    };
    let mut left = compose(folder.as_deref(), full);
    if !fits(&left) {
        left = compose(folder.as_deref(), false);
    }
    if !fits(&left) {
        left = compose(None, false);
    }
    (left, right)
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
