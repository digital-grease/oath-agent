//! A picker: a command's options listed to choose from ("`:theme` should have a
//! picker list with the available options").
//!
//! `:theme`, `:reasoning`, `:pin` and `:open` given nothing to name open
//! one over the transcript's foot: its options, the one in effect marked,
//! narrowed by what is typed, Up and Down to move, Enter to choose, Esc to
//! close. A choice is handled as its line typed (`:theme nord`), so a
//! picker adds no way to act a command does not already have, and a
//! command given what it names acts as before. A theme's picker shows each
//! theme as it is moved to, and Esc puts the one in use back.

use crate::render::{Choice, Choices};

/// What a picker does as its selection moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preview {
    /// Nothing.
    None,
    /// Draws the client in the theme picked, `kept` the one to put back.
    Theme {
        /// The theme in use when the picker opened.
        kept: String,
    },
}

/// An open picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picker {
    /// What it offers.
    pub choices: Choices,
    /// What is typed to narrow them.
    pub filter: String,
    /// Which of those shown is picked.
    pub picked: usize,
    /// What moving the selection does.
    pub preview: Preview,
}

impl Picker {
    /// A picker of `choices`, the one in effect picked.
    #[must_use]
    pub fn new(choices: Choices, preview: Preview) -> Self {
        let picked = choices
            .items
            .iter()
            .position(|choice| choice.current)
            .unwrap_or(0);
        Self {
            choices,
            filter: String::new(),
            picked,
            preview,
        }
    }

    /// The options what is typed leaves, by their place among all: those
    /// whose label or what it says beside holds it, ignoring case.
    #[must_use]
    pub fn shown(&self) -> Vec<usize> {
        let wanted = self.filter.to_lowercase();
        self.choices
            .items
            .iter()
            .enumerate()
            .filter(|(_, choice)| {
                wanted.is_empty()
                    || choice.label.to_lowercase().contains(&wanted)
                    || choice.detail.to_lowercase().contains(&wanted)
            })
            .map(|(at, _)| at)
            .collect()
    }

    /// The option picked, of those shown.
    #[must_use]
    pub fn chosen(&self) -> Option<&Choice> {
        self.shown()
            .get(self.picked)
            .map(|at| &self.choices.items[*at])
    }

    /// The pick moved by `by`, within those shown.
    pub fn moved(&mut self, by: isize) {
        let last = self.shown().len().saturating_sub(1);
        self.picked = self.picked.saturating_add_signed(by).min(last);
    }

    /// `c` typed: the options narrowed, the first picked.
    pub fn typed(&mut self, c: char) {
        self.filter.push(c);
        self.picked = 0;
    }

    /// The last character typed taken back.
    pub fn untyped(&mut self) {
        self.filter.pop();
        self.picked = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choices() -> Choices {
        let choice = |label: &str, detail: &str, current: bool| Choice {
            label: label.to_owned(),
            detail: detail.to_owned(),
            line: format!(":theme {label}"),
            current,
        };
        Choices {
            title: "themes".to_owned(),
            items: vec![
                choice("default", "the terminal's sixteen", false),
                choice("nord", "an arctic palette", true),
                choice("dracula", "vivid on dark", false),
            ],
        }
    }

    // A picker opens on what is in effect, narrows as a person types, by a
    // label or what it says beside it, and moves within what it shows.
    #[test]
    fn a_picker_opens_on_what_is_in_effect_and_narrows_as_a_person_types() {
        let mut picker = Picker::new(choices(), Preview::None);
        assert_eq!(picker.chosen().unwrap().label, "nord");
        picker.moved(5);
        assert_eq!(picker.chosen().unwrap().label, "dracula");
        picker.moved(-9);
        assert_eq!(picker.chosen().unwrap().label, "default");
        // By what a choice says beside it, in either case.
        picker.typed('V');
        assert_eq!(picker.shown(), [2], "dracula's vivid");
        picker.untyped();
        assert_eq!(picker.shown(), [0, 1, 2], "nothing typed, every one");
        // By its label.
        picker.typed('n');
        picker.typed('o');
        assert_eq!(picker.shown(), [1]);
        assert_eq!(picker.chosen().unwrap().line, ":theme nord");
        picker.typed('z');
        assert!(picker.chosen().is_none(), "nothing matches");
    }
}
