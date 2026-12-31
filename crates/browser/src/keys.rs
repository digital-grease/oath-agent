//! Keys as a person names them, and as a browser is told of them.
//!
//! A key is told by three things: what it types or is called, where it is on the keyboard,
//! and the old number pages written long ago go by. A page listens for any of them, so
//! each is what a keyboard laid out for American English gives.

use std::fmt;

/// The keys held while another is pressed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Held {
    /// Alt, or Option.
    pub alt: bool,
    /// Ctrl.
    pub ctrl: bool,
    /// The one with the system's sign: Super, Windows or Command.
    pub meta: bool,
    /// Shift.
    pub shift: bool,
}

impl Held {
    /// As the protocol writes them.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.alt as u8 | (self.ctrl as u8) << 1 | (self.meta as u8) << 2 | (self.shift as u8) << 3
    }

    /// Each held, as the key it is.
    pub fn keys(self) -> impl Iterator<Item = Key> {
        [
            (self.alt, "Alt"),
            (self.ctrl, "Control"),
            (self.meta, "Meta"),
            (self.shift, "Shift"),
        ]
        .into_iter()
        .filter(|(held, _)| *held)
        .filter_map(|(_, name)| named(name))
    }
}

/// One key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// What it is called, or what it types: `Enter`, `a`, `A`.
    pub key: String,
    /// Where it is on the keyboard: `KeyA`.
    pub code: String,
    /// Its old number.
    pub number: u16,
    /// What it types, if anything.
    pub text: Option<String>,
}

/// A key and what is held with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chord {
    /// What is held.
    pub held: Held,
    /// What is pressed.
    pub key: Key,
}

impl Chord {
    /// What it types: nothing with a key held that makes it a command.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        if self.held.ctrl || self.held.alt || self.held.meta {
            None
        } else {
            self.key.text.as_deref()
        }
    }
}

impl fmt::Display for Chord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (held, name) in [
            (self.held.ctrl, "ctrl"),
            (self.held.alt, "alt"),
            (self.held.meta, "meta"),
            (self.held.shift, "shift"),
        ] {
            if held {
                write!(f, "{name}+")?;
            }
        }
        f.write_str(&self.key.key)
    }
}

type Named = (
    &'static str,
    &'static [&'static str],
    &'static str,
    u16,
    Option<&'static str>,
);

/// The keys with names of their own: what each is called, other ways to write it, where it
/// is, its number, and what it types.
const NAMED: &[Named] = &[
    ("Enter", &["return"], "Enter", 13, Some("\r")),
    ("Tab", &[], "Tab", 9, None),
    ("Escape", &["esc"], "Escape", 27, None),
    ("Backspace", &[], "Backspace", 8, None),
    ("Delete", &["del"], "Delete", 46, None),
    ("Insert", &["ins"], "Insert", 45, None),
    ("Home", &[], "Home", 36, None),
    ("End", &[], "End", 35, None),
    ("PageUp", &["page_up", "pgup"], "PageUp", 33, None),
    ("PageDown", &["page_down", "pgdn"], "PageDown", 34, None),
    ("ArrowUp", &["up"], "ArrowUp", 38, None),
    ("ArrowDown", &["down"], "ArrowDown", 40, None),
    ("ArrowLeft", &["left"], "ArrowLeft", 37, None),
    ("ArrowRight", &["right"], "ArrowRight", 39, None),
    ("ContextMenu", &["menu"], "ContextMenu", 93, None),
    ("CapsLock", &[], "CapsLock", 20, None),
    ("Alt", &["option"], "AltLeft", 18, None),
    ("Control", &["ctrl"], "ControlLeft", 17, None),
    (
        "Meta",
        &["cmd", "command", "super", "win"],
        "MetaLeft",
        91,
        None,
    ),
    ("Shift", &[], "ShiftLeft", 16, None),
    (" ", &["space"], "Space", 32, Some(" ")),
];

/// The keys that type a sign: the sign alone, the one with shift, where, and the number.
const SIGNS: &[(char, char, &str, u16)] = &[
    ('0', ')', "Digit0", 48),
    ('1', '!', "Digit1", 49),
    ('2', '@', "Digit2", 50),
    ('3', '#', "Digit3", 51),
    ('4', '$', "Digit4", 52),
    ('5', '%', "Digit5", 53),
    ('6', '^', "Digit6", 54),
    ('7', '&', "Digit7", 55),
    ('8', '*', "Digit8", 56),
    ('9', '(', "Digit9", 57),
    ('-', '_', "Minus", 189),
    ('=', '+', "Equal", 187),
    ('[', '{', "BracketLeft", 219),
    (']', '}', "BracketRight", 221),
    ('\\', '|', "Backslash", 220),
    (';', ':', "Semicolon", 186),
    ('\'', '"', "Quote", 222),
    ('`', '~', "Backquote", 192),
    (',', '<', "Comma", 188),
    ('.', '>', "Period", 190),
    ('/', '?', "Slash", 191),
];

/// The key `name` names, whatever case it is written in.
fn named(name: &str) -> Option<Key> {
    let lower = name.to_ascii_lowercase();
    if let Some((key, _, code, number, text)) = NAMED
        .iter()
        .find(|(key, others, ..)| key.eq_ignore_ascii_case(name) || others.contains(&&*lower))
    {
        return Some(Key {
            key: (*key).to_owned(),
            code: (*code).to_owned(),
            number: *number,
            text: text.map(str::to_owned),
        });
    }
    // F1 to F24.
    let function: u16 = lower.strip_prefix('f')?.parse().ok()?;
    (1..=24).contains(&function).then(|| Key {
        key: format!("F{function}"),
        code: format!("F{function}"),
        number: 111 + function,
        text: None,
    })
}

/// The key that types `sign`, and whether shift is held for it; none for one no key of this
/// keyboard types.
#[must_use]
pub fn typing(sign: char) -> Option<(Key, bool)> {
    if sign.is_ascii_alphabetic() {
        let upper = sign.to_ascii_uppercase();
        return Some((
            Key {
                key: sign.to_string(),
                code: format!("Key{upper}"),
                number: upper as u16,
                text: Some(sign.to_string()),
            },
            sign.is_ascii_uppercase(),
        ));
    }
    match sign {
        ' ' => return named("space").map(|key| (key, false)),
        '\n' | '\r' => return named("Enter").map(|key| (key, false)),
        '\t' => return named("Tab").map(|key| (key, false)),
        _ => {}
    }
    let (_, shifted, code, number) = SIGNS
        .iter()
        .find(|(plain, shifted, ..)| sign == *plain || sign == *shifted)?;
    Some((
        Key {
            key: sign.to_string(),
            code: (*code).to_owned(),
            number: *number,
            text: Some(sign.to_string()),
        },
        sign == *shifted,
    ))
}

/// The keys `written` holds, as `ctrl+shift`.
///
/// # Errors
///
/// Which word is no such key.
pub fn modifiers(written: &str) -> Result<Held, String> {
    let mut held = Held::default();
    for word in written.split('+') {
        match named(word.trim()).as_ref().map(|key| key.key.as_str()) {
            Some("Alt") => held.alt = true,
            Some("Control") => held.ctrl = true,
            Some("Meta") => held.meta = true,
            Some("Shift") => held.shift = true,
            _ => {
                return Err(format!(
                    "{word:?} is no key that is held: ctrl, alt, shift, meta"
                ));
            }
        }
    }
    Ok(held)
}

/// Each chord `written` names, in their order: `ctrl+a Delete`.
///
/// # Errors
///
/// Which word is no key.
pub fn read(written: &str) -> Result<Vec<Chord>, String> {
    let chords: Result<Vec<Chord>, String> = written.split_whitespace().map(chord).collect();
    let chords = chords?;
    if chords.is_empty() {
        return Err("name a key, as Enter or ctrl+a".to_owned());
    }
    Ok(chords)
}

fn chord(written: &str) -> Result<Chord, String> {
    // The plus is itself a key: `+`, `ctrl++`.
    let (held, key) = match written.strip_suffix('+') {
        Some("") => (None, "+"),
        Some(held) => match held.strip_suffix('+') {
            Some(held) => (Some(held), "+"),
            None => return Err(format!("{written:?} holds keys and presses none")),
        },
        None => match written.rsplit_once('+') {
            Some((held, key)) => (Some(held), key),
            None => (None, written),
        },
    };
    let mut held = held.map_or(Ok(Held::default()), modifiers)?;
    let mut signs = key.chars();
    let pressed = match (signs.next(), signs.next()) {
        (Some(sign), None) => typing(sign).map(|(key, shifted)| {
            held.shift |= shifted;
            key
        }),
        _ => named(key),
    };
    let mut key = pressed.ok_or_else(|| {
        format!("{key:?} is no key: a sign, or one by its name, as Enter, Tab, ArrowDown or F5")
    })?;
    // With shift a letter is its capital, however it was written.
    if held.shift && key.key.len() == 1 && key.key.chars().all(|sign| sign.is_ascii_lowercase()) {
        key.key.make_ascii_uppercase();
        key.text = Some(key.key.clone());
    }
    Ok(Chord { held, key })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chord_is_read_as_a_person_writes_it() {
        let read = |text: &str| {
            read(text)
                .unwrap()
                .into_iter()
                .map(|chord| (chord.to_string(), chord.key.code, chord.key.number))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            read("Ctrl+a delete"),
            [
                ("ctrl+a".to_owned(), "KeyA".to_owned(), 65),
                ("Delete".to_owned(), "Delete".to_owned(), 46),
            ]
        );
        assert_eq!(read("shift+a")[0].0, "shift+A");
        assert_eq!(read("A")[0].0, "shift+A");
        assert_eq!(read("?")[0].1, "Slash");
        assert_eq!(read("ctrl++")[0].0, "ctrl+shift++");
        assert_eq!(read("+")[0].1, "Equal");
        assert_eq!(read("return")[0].0, "Enter");
        assert_eq!(read("f12")[0].2, 123);
    }

    // What a command types is nothing; what is only shifted types its sign.
    #[test]
    fn a_chord_types_only_where_it_is_no_command() {
        let text = |written: &str| read(written).unwrap()[0].text().map(str::to_owned);
        assert_eq!(text("a").as_deref(), Some("a"));
        assert_eq!(text("shift+a").as_deref(), Some("A"));
        assert_eq!(text("Enter").as_deref(), Some("\r"));
        assert_eq!(text("ctrl+a"), None);
        assert_eq!(text("Escape"), None);
    }

    #[test]
    fn a_word_that_is_no_key_is_said() {
        for (wrong, why) in [
            ("", "name a key"),
            ("Retrun", "Retrun"),
            ("ctrl+", "presses none"),
            ("hyper+a", "hyper"),
            ("é", "is no key"),
            ("f25", "is no key"),
        ] {
            let said = read(wrong).unwrap_err();
            assert!(said.contains(why), "{wrong}: {said}");
        }
        assert_eq!(modifiers("ctrl+shift").unwrap().bits(), 2 | 8);
    }
}
