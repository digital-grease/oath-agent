//! The input box's buffer: a prompt of several lines edited as a line
//! editor edits one.
//!
//! The widget is the client's own (**Provisional**, choice left to this unit):
//! what it must do, several lines, wide characters measured by their display
//! width, a paste kept whole and motion by words, is a few hundred lines over a
//! vector of characters, and a crate for it would have to follow Ratatui's
//! releases for no part of it the client needs. The buffer is pure: it knows
//! nothing of the terminal, so a test drives it key by key. It draws a
//! character no person can see as its escape.

use unicode_width::UnicodeWidthChar as _;

/// The prompt being typed and the cursor in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputBox {
    chars: Vec<char>,
    /// The character the cursor stands before, `chars.len()` at the end.
    cursor: usize,
}

/// A buffer's rows as the box draws them at a width, and where its cursor
/// stands among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawn {
    /// Each row's text, a line wrapped at the width by display columns.
    pub rows: Vec<String>,
    /// The cursor's row and its column, in display columns.
    pub cursor: (usize, usize),
}

impl InputBox {
    /// An empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            chars: Vec::new(),
            cursor: 0,
        }
    }

    /// The buffer's text.
    #[must_use]
    pub fn text(&self) -> String {
        self.chars.iter().collect()
    }

    /// Whether it holds nothing at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }

    /// The cursor, as the character it stands before.
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// The buffer replaced by `text`, the cursor at its end.
    pub fn set(&mut self, text: &str) {
        self.chars = text.chars().collect();
        self.cursor = self.chars.len();
    }

    /// The buffer emptied.
    pub fn clear(&mut self) {
        self.chars.clear();
        self.cursor = 0;
    }

    /// The buffer with each character a dot, for what is not to be seen.
    #[must_use]
    pub fn unseen(&self) -> Self {
        Self {
            chars: vec!['•'; self.chars.len()],
            cursor: self.cursor,
        }
    }

    /// `text`, as it was last put in, taken out again, the cursor where it was.
    pub fn remove(&mut self, text: &str) {
        let text: Vec<char> = text
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .chars()
            .collect();
        if text.is_empty() {
            return;
        }
        let found = self
            .chars
            .windows(text.len())
            .rposition(|within| within == text.as_slice());
        if let Some(at) = found {
            self.chars.drain(at..at + text.len());
            self.cursor = at;
        }
    }

    /// Take the text, leaving the buffer empty.
    pub fn take(&mut self) -> String {
        let text = self.text();
        self.clear();
        text
    }

    /// `c` typed at the cursor.
    pub fn insert(&mut self, c: char) {
        self.chars.insert(self.cursor, c);
        self.cursor += 1;
    }

    /// `text` put in at the cursor whole, a paste's line breaks, however
    /// the terminal wrote them, made line breaks of the buffer.
    pub fn insert_str(&mut self, text: &str) {
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        for c in text.chars() {
            self.insert(c);
        }
    }

    /// The first character of the cursor's line.
    fn line_start_of(&self, at: usize) -> usize {
        self.chars[..at]
            .iter()
            .rposition(|c| *c == '\n')
            .map_or(0, |newline| newline + 1)
    }

    /// Where the cursor's line ends: its line break, or the buffer's end.
    fn line_end_of(&self, at: usize) -> usize {
        self.chars[at..]
            .iter()
            .position(|c| *c == '\n')
            .map_or(self.chars.len(), |newline| at + newline)
    }

    /// Whether the cursor is on the buffer's first line.
    #[must_use]
    pub fn on_first_line(&self) -> bool {
        !self.chars[..self.cursor].contains(&'\n')
    }

    /// Whether the cursor is on its last line.
    #[must_use]
    pub fn on_last_line(&self) -> bool {
        !self.chars[self.cursor..].contains(&'\n')
    }

    /// Whether Enter continues the prompt rather than sending it: the
    /// cursor at the end of a line that ends in a backslash.
    #[must_use]
    pub fn continues(&self) -> bool {
        self.cursor == self.line_end_of(self.cursor)
            && self.cursor > self.line_start_of(self.cursor)
            && self.chars[self.cursor - 1] == '\\'
    }

    /// The backslash before the cursor made a line break.
    pub fn continue_line(&mut self) {
        if self.continues() {
            self.chars[self.cursor - 1] = '\n';
        }
    }

    /// The character before the cursor deleted.
    pub fn delete_back(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.chars.remove(self.cursor);
        }
    }

    /// The character under the cursor deleted.
    pub fn delete_forward(&mut self) {
        if self.cursor < self.chars.len() {
            self.chars.remove(self.cursor);
        }
    }

    /// The cursor a character back.
    pub const fn left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    /// The cursor a character forward.
    pub fn right(&mut self) {
        self.cursor = (self.cursor + 1).min(self.chars.len());
    }

    /// The cursor at its line's start.
    pub fn line_start(&mut self) {
        self.cursor = self.line_start_of(self.cursor);
    }

    /// The cursor at its line's end.
    pub fn line_end(&mut self) {
        self.cursor = self.line_end_of(self.cursor);
    }

    /// The display columns of the cursor's line before it.
    fn column(&self) -> usize {
        width(&self.chars[self.line_start_of(self.cursor)..self.cursor])
    }

    /// The character of the line starting at `start` nearest `column`
    /// display columns in, never past the line's end.
    fn at_column(&self, start: usize, column: usize) -> usize {
        let end = self.line_end_of(start);
        let mut used = 0;
        let mut at = start;
        while at < end {
            let next = used + columns_of(self.chars[at]);
            if next > column {
                break;
            }
            used = next;
            at += 1;
        }
        at
    }

    /// The cursor a line up, at the same display column where the line
    /// is long enough; `false` on the first line, where nothing moves.
    pub fn up(&mut self) -> bool {
        if self.on_first_line() {
            return false;
        }
        let column = self.column();
        let this = self.line_start_of(self.cursor);
        let above = self.line_start_of(this - 1);
        self.cursor = self.at_column(above, column);
        true
    }

    /// The cursor a line down; `false` on the last line.
    pub fn down(&mut self) -> bool {
        if self.on_last_line() {
            return false;
        }
        let column = self.column();
        let below = self.line_end_of(self.cursor) + 1;
        self.cursor = self.at_column(below, column);
        true
    }

    /// The cursor back over what is not a word and then the word before
    /// it.
    pub fn word_back(&mut self) {
        while self.cursor > 0 && !word(self.chars[self.cursor - 1]) {
            self.cursor -= 1;
        }
        while self.cursor > 0 && word(self.chars[self.cursor - 1]) {
            self.cursor -= 1;
        }
    }

    /// The cursor forward over what is not a word and then the word after.
    pub fn word_forward(&mut self) {
        while self.cursor < self.chars.len() && !word(self.chars[self.cursor]) {
            self.cursor += 1;
        }
        while self.cursor < self.chars.len() && word(self.chars[self.cursor]) {
            self.cursor += 1;
        }
    }

    /// The word before the cursor deleted, as a shell's Ctrl-W deletes
    /// one: back over spaces, then to the space before the word, never
    /// past the line's start.
    pub fn delete_word(&mut self) {
        let start = self.line_start_of(self.cursor);
        let mut from = self.cursor;
        while from > start && self.chars[from - 1].is_whitespace() {
            from -= 1;
        }
        while from > start && !self.chars[from - 1].is_whitespace() {
            from -= 1;
        }
        self.chars.drain(from..self.cursor);
        self.cursor = from;
    }

    /// Everything from the line's start to the cursor deleted.
    pub fn delete_to_start(&mut self) {
        let start = self.line_start_of(self.cursor);
        self.chars.drain(start..self.cursor);
        self.cursor = start;
    }

    /// Everything from the cursor to the line's end deleted; at a line's
    /// end its line break, joining the next.
    pub fn delete_to_end(&mut self) {
        let end = self.line_end_of(self.cursor);
        if end == self.cursor {
            self.delete_forward();
        } else {
            self.chars.drain(self.cursor..end);
        }
    }

    /// The rows the buffer draws as at `width` display columns, each line
    /// wrapped where its next character would pass the width, and the
    /// cursor's place; a cursor after a full row stands at the next row's
    /// start.
    #[must_use]
    pub fn drawn(&self, width: usize) -> Drawn {
        let width = width.max(1);
        let mut rows = vec![String::new()];
        let mut used = 0;
        let mut cursor = None;
        for (at, c) in self.chars.iter().enumerate() {
            let columns = if *c == '\n' { 0 } else { columns_of(*c) };
            if *c != '\n' && used + columns > width && used > 0 {
                rows.push(String::new());
                used = 0;
            }
            if at == self.cursor {
                cursor = Some((rows.len() - 1, used));
            }
            if *c == '\n' {
                rows.push(String::new());
                used = 0;
            } else {
                rows.last_mut().expect("a row").push_str(&shown(*c));
                used += columns;
            }
        }
        let cursor = cursor.unwrap_or_else(|| {
            if used >= width {
                rows.push(String::new());
                (rows.len() - 1, 0)
            } else {
                (rows.len() - 1, used)
            }
        });
        Drawn { rows, cursor }
    }
}

/// Whether `c` is part of a word, for Alt-B and Alt-F.
fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `c` as the box draws it: a character no person can see, a terminal's
/// escape among them, written as its escape, as the transcript writes one, so a
/// paste never reaches the terminal as a control; any other as itself. The
/// prompt sent keeps it as it was.
fn shown(c: char) -> String {
    oath_core::text::reveal(c.encode_utf8(&mut [0; 4])).into_owned()
}

/// The display columns `c` is drawn in.
fn columns_of(c: char) -> usize {
    shown(c).chars().map(|c| c.width().unwrap_or(0)).sum()
}

/// The display columns of `chars`.
fn width(chars: &[char]) -> usize {
    chars.iter().map(|c| columns_of(*c)).sum()
}
