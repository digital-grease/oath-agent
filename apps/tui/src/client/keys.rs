//! The client's keys: one table, read by its dispatcher, shown by its help
//! and written in the guide.
//!
//! [`KEY_BINDINGS`] lists every key the client binds, where it acts and a
//! line of help. The dispatcher ([`dispatch`]) finds a key's action in it
//! and nowhere else, F1 and `?` show it ([`super::state::ClientState`]'s
//! help), and `guide/shell.md`'s table of keys is held to it by a test, so
//! a key cannot be bound, shown or documented without the other two. The
//! bindings are fixed in this milestone; rebinding them is carried. None is
//! Ctrl-B, `tmux`'s prefix, which `tmux` keeps for itself.
//!
//! A character typed into the input box is not a binding: it is the
//! prompt. So `?` with the input box focused is a character of a prompt,
//! and shows the keys only with the transcript or the panel focused.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// Where a key acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Whatever has the focus.
    Everywhere,
    /// The input box.
    Input,
    /// The transcript.
    Transcript,
    /// The questions panel.
    Panel,
}

impl Place {
    /// How the help and the guide name it.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Everywhere => "everywhere",
            Self::Input => "the input box",
            Self::Transcript => "the transcript",
            Self::Panel => "the panel",
        }
    }
}

/// What a key does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Show the keys, in an overlay.
    Help,
    /// Scroll the transcript up a page.
    PageUp,
    /// Scroll it down a page.
    PageDown,
    /// Scroll it up a line.
    LineUp,
    /// Scroll it down a line.
    LineDown,
    /// Move the focus on.
    FocusNext,
    /// Move the focus back.
    FocusBack,
    /// Close what is open, else focus the input box.
    Close,
    /// Clear the prompt; on an empty one cancel the turn; again, leave.
    Interrupt,
    /// Leave the screen and suspend.
    Suspend,
    /// Send the prompt.
    Send,
    /// Add a line to it.
    Newline,
    /// The cursor a character left.
    Left,
    /// The cursor a character right.
    Right,
    /// The cursor a line up, or an older prompt from the history.
    Up,
    /// The cursor a line down, or a newer prompt.
    Down,
    /// The line's start.
    LineStart,
    /// The line's end.
    LineEnd,
    /// A word back.
    WordBack,
    /// A word forward.
    WordForward,
    /// Delete the character before the cursor.
    DeleteBack,
    /// Delete the character under it.
    DeleteForward,
    /// Delete the word before it.
    DeleteWord,
    /// Delete to the line's start.
    DeleteToStart,
    /// Delete to the line's end.
    DeleteToEnd,
    /// Search the history.
    HistorySearch,
    /// Compose the prompt in the person's editor.
    Compose,
    /// Attach the picture on the clipboard.
    Attach,
    /// Select the message above.
    SelectUp,
    /// Select the message below.
    SelectDown,
    /// The transcript's start.
    Top,
    /// The transcript's end.
    Bottom,
    /// Search the transcript.
    Search,
    /// The next match.
    NextMatch,
    /// The previous match.
    PreviousMatch,
    /// Copy the selected message.
    CopySelected,
    /// Copy the latest answer.
    CopyAnswer,
    /// Open the selected message's changed file.
    OpenChange,
    /// Open the selected tool call's block, or fold it.
    ToggleCall,
    /// Open every tool call's block, or fold every one.
    ToggleCalls,
    /// Open the questions panel and focus it.
    Questions,
    /// Select the row above in the panel.
    PanelUp,
    /// Select the row below in the panel.
    PanelDown,
    /// Act on the panel's selected row: an answer chosen, an approval
    /// shown whole, a question answered in the input box, a sign-in begun.
    PanelEnter,
    /// Answer the selected approval `deny`, or decline a sign-in.
    AnswerDeny,
    /// Answer it `once`.
    AnswerOnce,
    /// Answer it `task`.
    AnswerTask,
    /// Answer it `session`.
    AnswerSession,
    /// Answer it `policy`, asked once more before it is sent.
    AnswerPolicy,
}

/// One key as the terminal reports it: its code and the modifiers that
/// matter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chord {
    /// The key.
    pub code: KeyCode,
    /// Control, Alt or Shift held with it.
    pub modifiers: KeyModifiers,
}

impl Chord {
    /// A key with no modifier.
    #[must_use]
    pub const fn plain(code: KeyCode) -> Self {
        Self {
            code,
            modifiers: KeyModifiers::NONE,
        }
    }

    /// Control and a letter.
    #[must_use]
    pub const fn ctrl(c: char) -> Self {
        Self {
            code: KeyCode::Char(c),
            modifiers: KeyModifiers::CONTROL,
        }
    }

    /// Alt and a key.
    #[must_use]
    pub const fn alt(code: KeyCode) -> Self {
        Self {
            code,
            modifiers: KeyModifiers::ALT,
        }
    }

    /// Shift and a key that is not a character.
    #[must_use]
    pub const fn shift(code: KeyCode) -> Self {
        Self {
            code,
            modifiers: KeyModifiers::SHIFT,
        }
    }

    /// The chord a key event is: a character's Shift and Shift-Tab's
    /// dropped, since the character itself (`Y`, `N`) or the key says it,
    /// and only Control, Alt and Shift kept.
    #[must_use]
    pub fn of(key: &KeyEvent) -> Self {
        let mut modifiers =
            key.modifiers & (KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SHIFT);
        if matches!(key.code, KeyCode::Char(_) | KeyCode::BackTab) {
            modifiers.remove(KeyModifiers::SHIFT);
        }
        let code = match key.code {
            // A control character's letter is the same key in either case.
            KeyCode::Char(c) if modifiers.contains(KeyModifiers::CONTROL) => {
                KeyCode::Char(c.to_ascii_lowercase())
            }
            code => code,
        };
        Self { code, modifiers }
    }
}

/// One binding: the keys as the guide writes them, where they act, a line
/// of help, the action, and each sequence of chords that is it.
#[derive(Debug, Clone, Copy)]
pub struct KeyBinding {
    /// The keys, as `guide/shell.md` and the help write them.
    pub keys: &'static str,
    /// Where they act.
    pub places: &'static [Place],
    /// A line of help.
    pub help: &'static str,
    /// What they do.
    pub action: Action,
    /// Each sequence of chords that is the binding: most one chord, Ctrl-X
    /// Ctrl-E two.
    pub chords: &'static [&'static [Chord]],
}

impl KeyBinding {
    /// Where it acts, as the help and the guide write it.
    #[must_use]
    pub fn where_words(&self) -> String {
        self.places
            .iter()
            .map(|place| place.words())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

const EVERYWHERE: &[Place] = &[Place::Everywhere];
const INPUT: &[Place] = &[Place::Input];
const TRANSCRIPT: &[Place] = &[Place::Transcript];

/// Every key the client binds: the dispatcher reads it, the help shows it and
/// `guide/shell.md` holds it, a test keeping the three one list.
pub const KEY_BINDINGS: &[KeyBinding] = &[
    KeyBinding {
        keys: "F1",
        places: EVERYWHERE,
        help: "show the keys; Esc closes",
        action: Action::Help,
        chords: &[&[Chord::plain(KeyCode::F(1))]],
    },
    KeyBinding {
        keys: "`?`",
        places: &[Place::Transcript, Place::Panel],
        help: "show the keys; in the input box it is a character of the prompt",
        action: Action::Help,
        chords: &[&[Chord::plain(KeyCode::Char('?'))]],
    },
    KeyBinding {
        keys: "PageUp",
        places: EVERYWHERE,
        help: "scroll the transcript a page up",
        action: Action::PageUp,
        chords: &[&[Chord::plain(KeyCode::PageUp)]],
    },
    KeyBinding {
        keys: "PageDown",
        places: EVERYWHERE,
        help: "scroll it a page down",
        action: Action::PageDown,
        chords: &[&[Chord::plain(KeyCode::PageDown)]],
    },
    KeyBinding {
        keys: "Shift-Up",
        places: EVERYWHERE,
        help: "scroll the transcript a line up",
        action: Action::LineUp,
        chords: &[&[Chord::shift(KeyCode::Up)]],
    },
    KeyBinding {
        keys: "Shift-Down",
        places: EVERYWHERE,
        help: "scroll it a line down",
        action: Action::LineDown,
        chords: &[&[Chord::shift(KeyCode::Down)]],
    },
    KeyBinding {
        keys: "Tab",
        places: EVERYWHERE,
        help: "move the focus: the input box, the transcript, the panel",
        action: Action::FocusNext,
        chords: &[&[Chord::plain(KeyCode::Tab)]],
    },
    KeyBinding {
        keys: "Shift-Tab",
        places: EVERYWHERE,
        help: "move the focus back",
        action: Action::FocusBack,
        chords: &[&[Chord::plain(KeyCode::BackTab)]],
    },
    KeyBinding {
        keys: "Esc",
        places: EVERYWHERE,
        help: "close the search, the history or the keys; else back to the input box",
        action: Action::Close,
        chords: &[&[Chord::plain(KeyCode::Esc)]],
    },
    KeyBinding {
        keys: "Ctrl-C",
        places: EVERYWHERE,
        help: "clear the prompt; on an empty one cancel the running turn; twice within two \
               seconds, leave the client, the session going on",
        action: Action::Interrupt,
        chords: &[&[Chord::ctrl('c')]],
    },
    KeyBinding {
        keys: "Ctrl-Z",
        places: EVERYWHERE,
        help: "leave the screen and suspend; `fg` brings it back",
        action: Action::Suspend,
        chords: &[&[Chord::ctrl('z')]],
    },
    KeyBinding {
        keys: "Enter",
        places: INPUT,
        help: "send the prompt, whatever lines it holds; after a `\\` at a line's end, a new line",
        action: Action::Send,
        chords: &[&[Chord::plain(KeyCode::Enter)]],
    },
    KeyBinding {
        keys: "Alt-Enter, Ctrl-J",
        places: INPUT,
        help: "add a line",
        action: Action::Newline,
        chords: &[&[Chord::alt(KeyCode::Enter)], &[Chord::ctrl('j')]],
    },
    KeyBinding {
        keys: "Left",
        places: INPUT,
        help: "a character back",
        action: Action::Left,
        chords: &[&[Chord::plain(KeyCode::Left)]],
    },
    KeyBinding {
        keys: "Right",
        places: INPUT,
        help: "a character forward",
        action: Action::Right,
        chords: &[&[Chord::plain(KeyCode::Right)]],
    },
    KeyBinding {
        keys: "Up",
        places: INPUT,
        help: "a line up; on the first line, the prompt sent before",
        action: Action::Up,
        chords: &[&[Chord::plain(KeyCode::Up)]],
    },
    KeyBinding {
        keys: "Down",
        places: INPUT,
        help: "a line down; on the last line, the prompt sent after",
        action: Action::Down,
        chords: &[&[Chord::plain(KeyCode::Down)]],
    },
    KeyBinding {
        keys: "Home, Ctrl-A",
        places: INPUT,
        help: "the line's start",
        action: Action::LineStart,
        chords: &[&[Chord::plain(KeyCode::Home)], &[Chord::ctrl('a')]],
    },
    KeyBinding {
        keys: "End, Ctrl-E",
        places: INPUT,
        help: "the line's end",
        action: Action::LineEnd,
        chords: &[&[Chord::plain(KeyCode::End)], &[Chord::ctrl('e')]],
    },
    KeyBinding {
        keys: "Alt-B, Ctrl-Left",
        places: INPUT,
        help: "a word back",
        action: Action::WordBack,
        chords: &[
            &[Chord::alt(KeyCode::Char('b'))],
            &[Chord {
                code: KeyCode::Left,
                modifiers: KeyModifiers::CONTROL,
            }],
        ],
    },
    KeyBinding {
        keys: "Alt-F, Ctrl-Right",
        places: INPUT,
        help: "a word forward",
        action: Action::WordForward,
        chords: &[
            &[Chord::alt(KeyCode::Char('f'))],
            &[Chord {
                code: KeyCode::Right,
                modifiers: KeyModifiers::CONTROL,
            }],
        ],
    },
    KeyBinding {
        keys: "Backspace, Ctrl-H",
        places: INPUT,
        help: "delete the character before the cursor",
        action: Action::DeleteBack,
        chords: &[&[Chord::plain(KeyCode::Backspace)], &[Chord::ctrl('h')]],
    },
    KeyBinding {
        keys: "Delete",
        places: INPUT,
        help: "delete the character under the cursor",
        action: Action::DeleteForward,
        chords: &[&[Chord::plain(KeyCode::Delete)]],
    },
    KeyBinding {
        keys: "Ctrl-W",
        places: INPUT,
        help: "delete the word before the cursor",
        action: Action::DeleteWord,
        chords: &[&[Chord::ctrl('w')]],
    },
    KeyBinding {
        keys: "Ctrl-U",
        places: INPUT,
        help: "delete to the line's start",
        action: Action::DeleteToStart,
        chords: &[&[Chord::ctrl('u')]],
    },
    KeyBinding {
        keys: "Ctrl-K",
        places: INPUT,
        help: "delete to the line's end",
        action: Action::DeleteToEnd,
        chords: &[&[Chord::ctrl('k')]],
    },
    KeyBinding {
        keys: "Ctrl-R",
        places: INPUT,
        help: "search the prompts sent before: type to narrow, Ctrl-R or Up for an older one, \
               Down a newer, Enter takes it, Esc closes",
        action: Action::HistorySearch,
        chords: &[&[Chord::ctrl('r')]],
    },
    KeyBinding {
        keys: "Ctrl-V, Ctrl-X Ctrl-V",
        places: INPUT,
        help: "attach the picture on your clipboard, as `:attach` does; Tab attaches the files \
               a paste names",
        action: Action::Attach,
        chords: &[&[Chord::ctrl('v')], &[Chord::ctrl('x'), Chord::ctrl('v')]],
    },
    KeyBinding {
        keys: "Ctrl-X Ctrl-E",
        places: INPUT,
        help: "compose the prompt in your editor, as `:edit` does",
        action: Action::Compose,
        chords: &[&[Chord::ctrl('x'), Chord::ctrl('e')]],
    },
    KeyBinding {
        keys: "Up",
        places: TRANSCRIPT,
        help: "select the message above",
        action: Action::SelectUp,
        chords: &[&[Chord::plain(KeyCode::Up)]],
    },
    KeyBinding {
        keys: "Down",
        places: TRANSCRIPT,
        help: "select the message below",
        action: Action::SelectDown,
        chords: &[&[Chord::plain(KeyCode::Down)]],
    },
    KeyBinding {
        keys: "Home",
        places: TRANSCRIPT,
        help: "go to the transcript's start",
        action: Action::Top,
        chords: &[&[Chord::plain(KeyCode::Home)]],
    },
    KeyBinding {
        keys: "End",
        places: TRANSCRIPT,
        help: "go to its end",
        action: Action::Bottom,
        chords: &[&[Chord::plain(KeyCode::End)]],
    },
    KeyBinding {
        keys: "`/`",
        places: TRANSCRIPT,
        help: "search it as you type; Enter keeps the search, Esc closes it",
        action: Action::Search,
        chords: &[&[Chord::plain(KeyCode::Char('/'))]],
    },
    KeyBinding {
        keys: "`n`",
        places: TRANSCRIPT,
        help: "the next match",
        action: Action::NextMatch,
        chords: &[&[Chord::plain(KeyCode::Char('n'))]],
    },
    KeyBinding {
        keys: "`N`",
        places: TRANSCRIPT,
        help: "the previous match",
        action: Action::PreviousMatch,
        chords: &[&[Chord::plain(KeyCode::Char('N'))]],
    },
    KeyBinding {
        keys: "`y`",
        places: TRANSCRIPT,
        help: "copy the selected message",
        action: Action::CopySelected,
        chords: &[&[Chord::plain(KeyCode::Char('y'))]],
    },
    KeyBinding {
        keys: "`Y`",
        places: TRANSCRIPT,
        help: "copy the latest answer",
        action: Action::CopyAnswer,
        chords: &[&[Chord::plain(KeyCode::Char('Y'))]],
    },
    KeyBinding {
        keys: "`o`",
        places: TRANSCRIPT,
        help: "open the file the selected tool call changed in your editor, at its line",
        action: Action::OpenChange,
        chords: &[&[Chord::plain(KeyCode::Char('o'))]],
    },
    KeyBinding {
        keys: "Enter, Space",
        places: TRANSCRIPT,
        help: "open the selected tool call to show all it returned, or fold it to its line; a \
               click on its line does the same",
        action: Action::ToggleCall,
        chords: &[
            &[Chord::plain(KeyCode::Enter)],
            &[Chord::plain(KeyCode::Char(' '))],
        ],
    },
    KeyBinding {
        keys: "Ctrl-O",
        places: EVERYWHERE,
        help: "open every tool call, or fold every one; the calls after it arrive the same way",
        action: Action::ToggleCalls,
        chords: &[&[Chord::ctrl('o')]],
    },
    KeyBinding {
        keys: "Ctrl-Q",
        places: EVERYWHERE,
        help: "open the questions panel and move to it; again, fold it; a question arriving \
               never opens it or takes the focus",
        action: Action::Questions,
        chords: &[&[Chord::ctrl('q')]],
    },
    KeyBinding {
        keys: "Up",
        places: &[Place::Panel],
        help: "the question or answer above",
        action: Action::PanelUp,
        chords: &[&[Chord::plain(KeyCode::Up)]],
    },
    KeyBinding {
        keys: "Down",
        places: &[Place::Panel],
        help: "the question or answer below",
        action: Action::PanelDown,
        chords: &[&[Chord::plain(KeyCode::Down)]],
    },
    KeyBinding {
        keys: "Enter",
        places: &[Place::Panel],
        help: "on an answer, give it; on an approval, show all its call sends; on a question, \
               answer it in the input box; on a sign-in, sign in",
        action: Action::PanelEnter,
        chords: &[&[Chord::plain(KeyCode::Enter)]],
    },
    KeyBinding {
        keys: "`d`",
        places: &[Place::Panel],
        help: "deny the selected approval, or decline the sign-in or the agent's question",
        action: Action::AnswerDeny,
        chords: &[&[Chord::plain(KeyCode::Char('d'))]],
    },
    KeyBinding {
        keys: "`o`",
        places: &[Place::Panel],
        help: "allow it once, this call only",
        action: Action::AnswerOnce,
        chords: &[&[Chord::plain(KeyCode::Char('o'))]],
    },
    KeyBinding {
        keys: "`t`",
        places: &[Place::Panel],
        help: "allow it for the task",
        action: Action::AnswerTask,
        chords: &[&[Chord::plain(KeyCode::Char('t'))]],
    },
    KeyBinding {
        keys: "`s`",
        places: &[Place::Panel],
        help: "allow it for the session",
        action: Action::AnswerSession,
        chords: &[&[Chord::plain(KeyCode::Char('s'))]],
    },
    KeyBinding {
        keys: "`p`",
        places: &[Place::Panel],
        help: "allow it from now on, a standing rule for you; `p` again makes it, Esc keeps it \
               unanswered",
        action: Action::AnswerPolicy,
        chords: &[&[Chord::plain(KeyCode::Char('p'))]],
    },
];

/// A chord as the guide and the help write it: `Ctrl-X`, `Alt-Enter`,
/// `Shift-Up`, `F1`, a character in backticks.
#[must_use]
pub fn chord_name(chord: &Chord) -> String {
    let key = match chord.code {
        KeyCode::Char(' ') => "Space".to_owned(),
        KeyCode::Char(c) if chord.modifiers.is_empty() => format!("`{c}`"),
        KeyCode::Char(c) => c.to_ascii_uppercase().to_string(),
        KeyCode::F(n) => format!("F{n}"),
        KeyCode::BackTab => "Shift-Tab".to_owned(),
        KeyCode::PageUp => "PageUp".to_owned(),
        KeyCode::PageDown => "PageDown".to_owned(),
        other => format!("{other:?}"),
    };
    let mut name = String::new();
    for (held, word) in [
        (KeyModifiers::CONTROL, "Ctrl-"),
        (KeyModifiers::ALT, "Alt-"),
        (KeyModifiers::SHIFT, "Shift-"),
    ] {
        if chord.modifiers.contains(held) {
            name.push_str(word);
        }
    }
    name.push_str(&key);
    name
}

/// A binding's keys as its chords name them, each sequence's chords
/// joined by a space and the sequences by a comma: what its
/// [`KeyBinding::keys`] must say.
#[must_use]
pub fn chords_named(binding: &KeyBinding) -> String {
    binding
        .chords
        .iter()
        .map(|sequence| {
            sequence
                .iter()
                .map(chord_name)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What a key came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatched {
    /// A binding's action.
    Action(Action),
    /// The first chord of a sequence: the next key finishes it.
    Prefix(Chord),
    /// No binding: in the input box a character is typed, elsewhere
    /// nothing.
    Unbound,
}

/// The action `key` is with the focus at `focus`, read from
/// [`KEY_BINDINGS`] alone; `pending`, the first chord of a sequence the
/// previous key began.
#[must_use]
pub fn dispatch(pending: Option<Chord>, key: &KeyEvent, focus: Place) -> Dispatched {
    let chord = Chord::of(key);
    let here = KEY_BINDINGS.iter().filter(|binding| {
        binding
            .places
            .iter()
            .any(|place| *place == Place::Everywhere || *place == focus)
    });
    let mut prefix = false;
    for binding in here {
        for sequence in binding.chords {
            match (pending, sequence) {
                (Some(first), [one, two]) if *one == first && *two == chord => {
                    return Dispatched::Action(binding.action);
                }
                (None, [one]) if *one == chord => return Dispatched::Action(binding.action),
                (None, [one, _]) if *one == chord => prefix = true,
                _ => {}
            }
        }
    }
    if prefix {
        Dispatched::Prefix(chord)
    } else if pending.is_some() {
        // A sequence begun and not finished: the key stands alone.
        dispatch(None, key, focus)
    } else {
        Dispatched::Unbound
    }
}
