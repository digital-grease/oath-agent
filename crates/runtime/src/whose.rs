//! Whose a change of a person's settings is to apply, where an agent proposes it.
//!
//! An agent may say how a setting could be, and never set one. What is done with
//! that is decided by the change, never by who asks nor by what they say of it: some
//! are made on the person's yes, some on a yes that says what it costs them, and one
//! that lets an agent do more, names a program, or moves where words, work or keys go
//! is made by the person's own hand. [`Change`] is what a setting of
//! [`crate::options`]' table says of each way it may be changed, and [`Change::of`]
//! reads it for one; a setting with no row there is by hand.

use toml::Value;

/// What of a setting's value an agent, and so its model, is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// The value.
    Value,
    /// That it is set, and no more: a program's arguments, what is sent beside a
    /// request, a machine of the person's own network, a folder of theirs.
    ThatItIsSet,
}

/// Who applies one change, from the least care to the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// The person, by a yes: it looks or feels different, and gives nobody anything.
    Yes,
    /// The same, by a yes that says this of it.
    Said(&'static str),
    /// The person, by their own hand, since this is so of it.
    Hand(&'static str),
}

impl Whose {
    const fn care(self) -> u8 {
        match self {
            Self::Yes => 0,
            Self::Said(_) => 1,
            Self::Hand(_) => 2,
        }
    }

    /// The one of the two that takes more care: a change is as its loosest part.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        if other.care() > self.care() {
            other
        } else {
            self
        }
    }
}

/// How much of a setting there is where nothing sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unset {
    /// As much as there is: a limit nobody set.
    Most,
    /// None of it.
    Least,
    /// Nobody can tell, so neither can they tell which way a change from it goes.
    Unknown,
}

/// What a setting says of each way it may be changed.
#[derive(Debug, Clone, Copy)]
pub enum Change {
    /// The same whichever way.
    Always(Whose),
    /// Turned on, or off.
    Switch {
        /// To yes.
        on: Whose,
        /// To no.
        off: Whose,
    },
    /// A number or a size made smaller, or larger.
    Amount {
        /// To less of it.
        less: Whose,
        /// To more of it.
        more: Whose,
        /// How much it is where nothing sets it and it has no default.
        unset: Unset,
    },
    /// A number that gives something once it is not nought.
    FromNone {
        /// From nought to any.
        begins: Whose,
        /// From any to nought.
        ends: Whose,
        /// From some to more or fewer.
        between: Whose,
    },
    /// A size on the disk: more of it on a yes while it is a small part of what is
    /// free, else by hand, as less is.
    Room {
        /// To less of it.
        less: Whose,
        /// To more, where there is room.
        more: Whose,
    },
    /// Of several, some taken out, or put in.
    Items {
        /// Some are gone.
        fewer: Whose,
        /// Some are new.
        more: Whose,
    },
    /// Taken away, or set to something.
    Set {
        /// To nothing.
        away: Whose,
        /// To anything.
        to: Whose,
    },
    /// Set to one word, or to any other.
    Word {
        /// The word.
        word: &'static str,
        /// To it.
        to: Whose,
        /// To another.
        other: Whose,
    },
    /// One of some words in order. Where nothing sets it, it is as something else has it, so that taking
    /// it away is whichever takes more care.
    Ranked {
        /// The words, from the least.
        order: fn() -> Vec<String>,
        /// Back towards the first.
        less: Whose,
        /// On towards the last.
        more: Whose,
    },
}

/// The part of a disk that is free that restore points may be let grow into on a yes.
///
/// **Provisional**: a tenth is noticed by nobody the day it is given.
const SMALL_PART: u64 = 10;

/// Why a size is by hand where it is more than that.
const MUCH_OF_THE_DISK: Whose = Whose::Hand("it is much of the disk that is free");

impl Whose {
    /// How it is applied, in words for the agent that may propose it.
    fn in_words(self) -> String {
        match self {
            Self::Yes => "on their yes".to_owned(),
            Self::Said(cost) => format!("on their yes, told that {cost}"),
            Self::Hand(why) => format!("theirs to apply by hand, since {why}"),
        }
    }
}

impl Change {
    /// Whose each way of changing it is, in words for the agent that may propose one.
    #[must_use]
    pub fn in_words(self) -> String {
        let word;
        let ways: Vec<(&str, Whose)> = match self {
            Self::Always(whose) => vec![("", whose)],
            Self::Switch { on, off } => vec![("on", on), ("off", off)],
            Self::Amount { less, more, .. } | Self::Ranked { less, more, .. } => {
                vec![("less", less), ("more", more)]
            }
            Self::FromNone {
                begins,
                ends,
                between,
            } => vec![
                ("from none to some", begins),
                ("to none", ends),
                ("else", between),
            ],
            Self::Room { less, more } => vec![
                ("less", less),
                ("more, by a small part of the disk that is free", more),
                ("more than that", MUCH_OF_THE_DISK),
            ],
            Self::Items { fewer, more } => vec![("one fewer", fewer), ("one more", more)],
            Self::Set { away, to } => vec![("taken away", away), ("set", to)],
            Self::Word {
                word: to_word,
                to,
                other,
            } => {
                word = format!("`{to_word}`");
                vec![(word.as_str(), to), ("anything else", other)]
            }
        };
        if ways.iter().all(|(_, whose)| *whose == ways[0].1) {
            return ways[0].1.in_words();
        }
        let ways: Vec<String> = ways
            .into_iter()
            .map(|(way, whose)| format!("{way}: {}", whose.in_words()))
            .collect();
        ways.join("; ")
    }

    /// Whose it is to change a setting from `was` to `would`, each none where nothing
    /// sets it and it has no default to stand for that; `free` is what is free on the
    /// disk oath writes to, where it is known. What cannot be told to be the more
    /// careful way is taken to be the other.
    #[must_use]
    pub fn of(self, was: Option<&Value>, would: Option<&Value>, free: Option<u64>) -> Whose {
        if was == would {
            return Whose::Yes;
        }
        match self {
            Self::Always(whose) => whose,
            Self::Switch { on, off } => match would.and_then(Value::as_bool) {
                Some(true) => on,
                Some(false) => off,
                None => on.or(off),
            },
            Self::Amount { less, more, unset } => match (was.map(amount), would.map(amount)) {
                (None, Some(Some(_))) if unset == Unset::Most => less,
                (None, Some(Some(_))) if unset == Unset::Least => more,
                (Some(Some(_)), None) if unset == Unset::Most => more,
                (Some(Some(_)), None) if unset == Unset::Least => less,
                (Some(Some(was)), Some(Some(would))) => by_order(&was, &would, less, more),
                _ => less.or(more),
            },
            Self::FromNone {
                begins,
                ends,
                between,
            } => {
                let some = |value: Option<&Value>| value.and_then(Value::as_integer).map(|n| n > 0);
                match (some(was), some(would)) {
                    (Some(true), Some(true)) => between,
                    (Some(false), Some(true)) => begins,
                    (Some(true), Some(false)) => ends,
                    _ => begins.or(ends).or(between),
                }
            }
            Self::Room { less, more } => match (was.map(amount), would.map(amount)) {
                (Some(Some(was)), Some(Some(would))) => {
                    let whose = by_order(&was, &would, less, more);
                    // Sizes are whole, and far below what a float holds exactly.
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let grows = (would.0 - was.0).max(0.0) as u64;
                    match free {
                        Some(free) if grows <= free / SMALL_PART => whose,
                        _ if grows > 0 => MUCH_OF_THE_DISK.or(whose),
                        _ => whose,
                    }
                }
                _ => less.or(MUCH_OF_THE_DISK),
            },
            Self::Items { fewer, more } => {
                let (was, would) = (items(was), items(would));
                let gone = was.iter().any(|item| !would.contains(item));
                let new = would.iter().any(|item| !was.contains(item));
                match (gone, new) {
                    (true, true) => fewer.or(more),
                    (true, false) => fewer,
                    (false, true) => more,
                    // The same in another order, which some lists mean something by.
                    (false, false) => fewer.or(more),
                }
            }
            Self::Set { away, to } => {
                if would.is_none_or(is_nothing) {
                    away
                } else {
                    to
                }
            }
            Self::Word { word, to, other } => {
                if would.and_then(Value::as_str) == Some(word) {
                    to
                } else {
                    other
                }
            }
            Self::Ranked { order, less, more } => {
                let order = order();
                let rank = |value: Option<&Value>| {
                    let word = value?.as_str()?;
                    order.iter().position(|one| one == word)
                };
                match (rank(was), rank(would)) {
                    // The least there is is no more than anything.
                    (_, Some(0)) => less,
                    (Some(was), Some(would)) if would < was => less,
                    (Some(was), Some(would)) if would == was => Whose::Yes,
                    _ => more.or(less),
                }
            }
        }
    }
}

/// `less` or `more` by which way the two lie, and whichever takes more care where they are not of
/// one measure.
fn by_order(was: &(f64, String), would: &(f64, String), less: Whose, more: Whose) -> Whose {
    if was.1 != would.1 {
        return less.or(more);
    }
    match would.0.total_cmp(&was.0) {
        std::cmp::Ordering::Less => less,
        std::cmp::Ordering::Equal => Whose::Yes,
        std::cmp::Ordering::Greater => more,
    }
}

/// How much `value` is, and of what: a number, a size in bytes, or a number with its unit, as
/// `5.00 USD`.
#[allow(clippy::cast_precision_loss)] // A size or a count, compared and never kept.
fn amount(value: &Value) -> Option<(f64, String)> {
    match value {
        Value::Integer(n) => Some((*n as f64, String::new())),
        Value::Float(n) => Some((*n, String::new())),
        Value::String(text) => {
            if let Ok(bytes) = crate::restore_points::parse_size(value) {
                return Some((bytes as f64, String::new()));
            }
            let (number, unit) = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
            let number = number.parse::<f64>().ok().filter(|n| n.is_finite())?;
            Some((number, unit.trim().to_uppercase()))
        }
        _ => None,
    }
}

/// The items of a list, or the entries of a table, each as one word.
fn items(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items.iter().map(Value::to_string).collect(),
        Some(Value::Table(entries)) => entries
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect(),
        Some(other) => vec![other.to_string()],
        None => Vec::new(),
    }
}

/// Whether a value says there is none: an empty list, table or word.
fn is_nothing(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.is_empty(),
        Value::Table(entries) => entries.is_empty(),
        Value::String(word) => word.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HAND: Whose = Whose::Hand("so");
    const SAID: Whose = Whose::Said("this");

    fn value(text: &str) -> Option<Value> {
        (!text.is_empty()).then(|| {
            let table: toml::Table = toml::from_str(&format!("v = {text}")).unwrap();
            table["v"].clone()
        })
    }

    fn of(change: Change, was: &str, would: &str) -> Whose {
        change.of(value(was).as_ref(), value(would).as_ref(), None)
    }

    #[test]
    fn a_change_is_as_its_loosest_part() {
        assert_eq!(Whose::Yes.or(SAID), SAID);
        assert_eq!(SAID.or(Whose::Yes), SAID);
        assert_eq!(HAND.or(SAID), HAND);
        assert_eq!(SAID.or(HAND), HAND);
    }

    // What cannot be told to be the more careful way is taken to be the other: a word where a
    // number was, another unit, nothing where nothing says what that is.
    #[test]
    fn what_cannot_be_told_is_taken_to_be_the_looser() {
        let amount = |unset| Change::Amount {
            less: Whose::Yes,
            more: HAND,
            unset,
        };
        for (was, would) in [("3", "\"many\""), ("\"5 USD\"", "\"4 EUR\""), ("true", "1")] {
            assert_eq!(of(amount(Unset::Most), was, would), HAND, "{was} {would}");
        }
        assert_eq!(of(amount(Unset::Unknown), "", "3"), HAND);
        assert_eq!(of(amount(Unset::Unknown), "3", ""), HAND);
        assert_eq!(of(amount(Unset::Most), "", "3"), Whose::Yes);
        assert_eq!(of(amount(Unset::Most), "3", ""), HAND);
        assert_eq!(of(amount(Unset::Least), "", "3"), HAND);
        assert_eq!(of(amount(Unset::Least), "3", ""), Whose::Yes);
        assert_eq!(
            of(amount(Unset::Most), "\"5.00 USD\"", "\"4 usd\""),
            Whose::Yes
        );
        assert_eq!(of(amount(Unset::Most), "3.0", "3"), Whose::Yes, "the same");
        let switch = Change::Switch {
            on: HAND,
            off: Whose::Yes,
        };
        assert_eq!(of(switch, "true", ""), HAND, "to nobody knows which");
    }

    #[test]
    fn a_list_changed_both_ways_is_as_the_looser_and_so_is_one_put_in_another_order() {
        let items = Change::Items {
            fewer: Whose::Yes,
            more: HAND,
        };
        let a = "[\"a\", \"b\"]";
        assert_eq!(of(items, a, "[\"a\"]"), Whose::Yes);
        assert_eq!(of(items, a, ""), Whose::Yes);
        assert_eq!(of(items, "[\"a\"]", a), HAND);
        assert_eq!(of(items, a, "[\"a\", \"c\"]"), HAND);
        assert_eq!(of(items, a, "[\"b\", \"a\"]"), HAND);
        // An entry changed is one gone and one new.
        assert_eq!(of(items, "{ x = 1 }", "{ x = 2 }"), HAND);
    }

    // A size may grow into a small part of what is free on a yes, and no further; nor at all
    // where nobody can say what is free.
    #[test]
    fn a_size_grows_on_a_yes_into_a_small_part_of_what_is_free() {
        let room = Change::Room {
            less: HAND,
            more: SAID,
        };
        let (two, three, forty) = (value("\"2GiB\""), value("\"3GiB\""), value("\"40GiB\""));
        let of = |was: &Option<Value>, would: &Option<Value>, free| {
            room.of(was.as_ref(), would.as_ref(), free)
        };
        let free = Some(100 << 30);
        assert_eq!(of(&two, &three, free), SAID);
        assert_eq!(of(&two, &forty, free), MUCH_OF_THE_DISK);
        assert_eq!(of(&two, &three, None), MUCH_OF_THE_DISK);
        assert_eq!(of(&three, &two, free), HAND);
        assert_eq!(
            of(&value("2147483648"), &two, free),
            Whose::Yes,
            "the same size"
        );
    }
}
