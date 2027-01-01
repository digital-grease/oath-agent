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
//!
//! The design spells out what "opaque" costs a client: "A client MUST NOT parse
//! it, order it, or do arithmetic on it; the only operations it needs are 'keep
//! the newest one I was given' and 'give it back'." So the wire form is a tagged
//! string rather than the number underneath it, and this type offers no ordering
//! and no accessor for the number. A client that cannot compare two cursors
//! cannot come to depend on their being comparable, and the tag is what lets the
//! encoding change later without the change being silent — which is exactly the
//! harm describes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use oath_core::event::GlobalSeq;

/// A client's position in the durable event stream.
///
/// Opaque by contract. The textual form is stable so a client can persist it
/// across restarts, but its structure is the server's business.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventCursor(u64);

/// The tag every cursor carries, naming the encoding that produced it.
///
/// A server that later changes what a cursor holds changes this with it, and a
/// client handing back an older form is refused rather than misread.
const ENCODING: &str = "c1";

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

    /// Whether this is before `other` in the history of one session. For what is built with this crate, as the
    /// editor's adapter is, so that the order stays this crate's to say: the wire form says nothing of it.
    #[must_use]
    pub const fn is_before(self, other: Self) -> bool {
        self.0 < other.0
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
}

impl fmt::Display for EventCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ENCODING}_{}", self.0)
    }
}

/// Why a cursor could not be read back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a cursor this server issued")]
pub struct CursorParseError;

impl FromStr for EventCursor {
    type Err = CursorParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.strip_prefix(ENCODING)
            .and_then(|rest| rest.strip_prefix('_'))
            .and_then(|value| value.parse().ok())
            .map(Self)
            .ok_or(CursorParseError)
    }
}

impl Serialize for EventCursor {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for EventCursor {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl schemars::JsonSchema for EventCursor {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("EventCursor")
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[a-z0-9]+_.+$",
            "description": "An opaque client position in the durable event stream. Store it and \
                            hand it back on reconnect. Do not parse it, order it, or do \
                            arithmetic on it: its structure is the server's and may change.",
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
    fn the_wire_form_is_not_the_ledger_counter() {
        // Publishing the counter directly would make a storage detail part of a
        // versioned public contract. A client handed will compare it; one handed
        // a tagged string has nothing to compare.
        let cursor = EventCursor::from_global_seq(GlobalSeq::new(12));
        let wire = serde_json::to_value(cursor).unwrap();
        assert!(wire.is_string(), "the wire form is opaque, not a number");
        assert_ne!(wire, serde_json::json!(12));
        assert_eq!(
            serde_json::from_value::<EventCursor>(wire).unwrap(),
            cursor,
            "and it round trips"
        );
    }

    #[test]
    fn a_cursor_from_another_encoding_is_refused_rather_than_misread() {
        // The tag is what makes a change of encoding detectable instead of
        // silent. A bare number is what a client would send if it had been
        // treating the cursor as one.
        assert!("12".parse::<EventCursor>().is_err());
        assert!("c0_12".parse::<EventCursor>().is_err());
        assert!("c1_12".parse::<EventCursor>().is_ok());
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
