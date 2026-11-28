//! Where each part of the client stands at a size.
//!
//! From the top: the transcript, the questions panel on its right when
//! the terminal is wide enough, the input box, three rows high and growing
//! with its buffer to a third of the screen, and the status bar. Below
//! the full layout's size the panel is an overlay only, the input box one
//! line and the status bar shorter; below the least size nothing is drawn
//! but a line saying the terminal is too small, and nothing is lost: the
//! state goes on, and the next resize draws it.

use ratatui::layout::Rect;

/// The width from which the questions panel stands beside the transcript.
///
/// **Provisional**: a 40-column panel beside an 80-column transcript, the width
/// a transcript keeps its lines readable at.
pub const PANEL_BESIDE_FROM: u16 = 120;

/// The questions panel's width beside the transcript.
///
/// **Provisional**, with [`PANEL_BESIDE_FROM`].
pub const PANEL_WIDTH: u16 = 40;

/// The least size the full layout is drawn at, columns and rows.
///
/// **Provisional**: sixty columns hold a status bar's short id, folder and
/// state, and sixteen rows a transcript of ten beside a three-line input box.
pub const FULL_LAYOUT: (u16, u16) = (60, 16);

/// The least size anything is drawn at, columns and rows; below it the
/// client says the terminal is too small.
///
/// **Provisional**: forty columns by ten rows leave a transcript of eight rows,
/// the least a person can follow a turn in.
pub const LEAST: (u16, u16) = (40, 10);

/// What the client says below [`LEAST`].
pub const TOO_SMALL: &str = "the terminal is too small";

/// The columns kept clear either side of the transcript and of the status
/// bar's words in the full layout, so neither runs against the screen's
/// edge.
pub const MARGIN: u16 = 1;

/// `area` with [`MARGIN`] columns kept clear either side.
#[must_use]
pub fn margined(area: Rect) -> Rect {
    Rect::new(
        area.x + MARGIN,
        area.y,
        area.width.saturating_sub(2 * MARGIN),
        area.height,
    )
}

/// Where each part stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Areas {
    /// The header: the folder, and the model and its reasoning level, in
    /// the full layout alone.
    pub header: Option<Rect>,
    /// The transcript pane.
    pub transcript: Rect,
    /// The questions panel beside it, where the terminal is wide enough.
    pub panel: Option<Rect>,
    /// The input box.
    pub input: Rect,
    /// The status bar.
    pub status: Rect,
    /// Whether the full layout is drawn; below it the input box is one
    /// line and the status bar shorter.
    pub full: bool,
    /// Whether the terminal is too small to draw anything but
    /// [`TOO_SMALL`].
    pub too_small: bool,
}

/// The areas of a terminal of `size`, columns and rows, its input box one
/// line of text.
#[must_use]
pub fn areas(size: (u16, u16)) -> Areas {
    areas_with(size, 1)
}

/// The rows the input box may grow to, its border included: a third of
/// the screen, and never fewer than three.
#[must_use]
pub fn input_box_most(rows: u16) -> u16 {
    (rows / 3).max(3)
}

/// The areas of a terminal of `size`, its input box as high as `wanted`
/// rows of text and its border, from three rows to
/// [`input_box_most`]; below the full layout one line whatever it holds.
#[must_use]
pub fn areas_with((columns, rows): (u16, u16), wanted: u16) -> Areas {
    if columns < LEAST.0 || rows < LEAST.1 {
        return Areas {
            header: None,
            transcript: Rect::new(0, 0, 0, 0),
            panel: None,
            input: Rect::new(0, 0, 0, 0),
            status: Rect::new(0, 0, 0, 0),
            full: false,
            too_small: true,
        };
    }
    let full = columns >= FULL_LAYOUT.0 && rows >= FULL_LAYOUT.1;
    // A bordered box of its buffer's rows, growing to a third of the
    // screen, or one line alone.
    let input_rows = if full {
        wanted.saturating_add(2).clamp(3, input_box_most(rows))
    } else {
        1
    };
    let status = Rect::new(0, rows - 1, columns, 1);
    let input = Rect::new(0, rows - 1 - input_rows, columns, input_rows);
    // The header's row above the transcript, in the full layout.
    let top = u16::from(full);
    let header = full.then(|| Rect::new(0, 0, columns, 1));
    let above = Rect::new(0, top, columns, rows - 1 - input_rows - top);
    let (transcript, panel) = if full && columns >= PANEL_BESIDE_FROM {
        (
            margined(Rect::new(0, top, columns - PANEL_WIDTH, above.height)),
            Some(Rect::new(
                columns - PANEL_WIDTH,
                top,
                PANEL_WIDTH,
                above.height,
            )),
        )
    } else if full {
        (margined(above), None)
    } else {
        (above, None)
    };
    Areas {
        header,
        transcript,
        panel,
        input,
        status,
        full,
        too_small: false,
    }
}
