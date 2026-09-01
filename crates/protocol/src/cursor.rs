//! The client's position in the event stream.
//!
//! The design says the public event sequence "may map to durable global sequence
//! plus live transient sequence semantics", while defines `global_seq` as the
//! committed-storage counter.
//!
//! Those are not the same thing, so this is a separate type. Publishing the
//! ledger's counter as the wire cursor would make an internal storage detail
//! part of a versioned public contract, and would leave nowhere to put transient
//! events (event model) when they need sequencing.
//!
//! An [`EventCursor`] is opaque to clients: they store it and hand it back, and
//! the server decides what it means.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use oath_core::event::GlobalSeq;

/// A client's position in the durable event stream.
///
/// Opaque by contract. The textual form is stable so a client can persist it
/// across restarts, but its structure is the server's business.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventCursor(u64);

impl EventCursor {
    /// The position before any event, for a client attaching fresh.
    pub const BEGINNING: Self = Self(0);

    /// The cursor corresponding to a committed ledger position.
    ///
    /// Crossing the boundary is deliberately explicit and one-way-ish: the
    /// server maps a `GlobalSeq` into a cursor to hand out, and maps a cursor
    /// back when a client returns one. No other code should convert between
    /// them casually.
    #[must_use]
    pub const fn from_global_seq(seq: GlobalSeq) -> Self {
        Self(seq.get())
    }

    /// The ledger position this cursor refers to, if any.
    ///
    /// `None` for [`EventCursor::BEGINNING`], which refers to no event.
    #[must_use]
    pub const fn to_global_seq(self) -> Option<GlobalSeq> {
        if self.0 == 0 {
            None
        } else {
            Some(GlobalSeq::new(self.0))
        }
    }

    /// The raw value, for logging and transport.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for EventCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for EventCursor {
    type Err = std::num::ParseIntError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(Self)
    }
}

impl schemars::JsonSchema for EventCursor {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("EventCursor")
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "integer",
            "minimum": 0,
            "description": "An opaque client position in the durable event stream. Store it and \
                            hand it back on reconnect; its structure is not part of the contract.",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_beginning_refers_to_no_event() {
        assert_eq!(EventCursor::BEGINNING.to_global_seq(), None);
    }

    #[test]
    fn a_cursor_round_trips_through_a_ledger_position() {
        let seq = GlobalSeq::new(81_291);
        let cursor = EventCursor::from_global_seq(seq);
        assert_eq!(cursor.to_global_seq(), Some(seq));
        assert_eq!(cursor.to_string().parse::<EventCursor>().unwrap(), cursor);
    }

    #[test]
    fn a_cursor_is_a_distinct_type_from_the_ledger_counter() {
        // The conversion is explicit in both directions, so a refactor cannot
        // accidentally start publishing `global_seq` as the public cursor.
        fn takes_cursor(_: EventCursor) {}
        let seq = GlobalSeq::FIRST;
        takes_cursor(EventCursor::from_global_seq(seq));
        // `takes_cursor(seq)` does not compile, which is the point.
    }
}
