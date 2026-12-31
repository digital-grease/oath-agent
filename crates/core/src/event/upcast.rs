//! Reading historical events forward into the current representation.
//!
//! Historical events remain stored in their original schema version, and
//! readers use upcasters into the current domain representations; the full
//! ledger is never rewritten for a normal event-schema change. The ledger is
//! append-only: migrating a payload happens on *read*, never by editing stored
//! bytes.
//!
//! Every event type is still at v1, so the registry ships empty. The mechanism
//! exists and is tested now because retrofitting it after the first schema
//! change would mean rewriting history, which an append-only ledger forbids.

use std::collections::BTreeMap;

use serde_json::Value;

use super::envelope::{EventType, SchemaVersion};
use super::payload::DomainEvent;

/// Why a stored event could not be read back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EventDecodeError {
    /// The stored version is newer than this build understands.
    ///
    /// Surfaced rather than guessed: a forward-incompatible read means the
    /// database was written by a newer binary, and silently misreading it would
    /// corrupt derived state.
    #[error(
        "event {event_type} is stored at {stored} but this build only understands up to {current}"
    )]
    FutureVersion {
        /// The event type.
        event_type: EventType,
        /// The version found in storage.
        stored: SchemaVersion,
        /// The newest version this build knows.
        current: SchemaVersion,
    },

    /// No upcaster bridges a gap between the stored version and the current one.
    #[error("no upcaster from {from} to {to} for event {event_type}")]
    MissingUpcaster {
        /// The event type.
        event_type: EventType,
        /// Where the chain stalled.
        from: SchemaVersion,
        /// Where it needed to reach.
        to: SchemaVersion,
    },

    /// An upcaster ran but produced something the next stage rejected.
    #[error("upcasting {event_type} from {from} failed: {message}")]
    UpcastFailed {
        /// The event type.
        event_type: EventType,
        /// The version being upcast from.
        from: SchemaVersion,
        /// What went wrong.
        message: String,
    },

    /// The payload did not deserialize into the current representation.
    #[error("event {event_type} payload is not valid at the current version: {message}")]
    MalformedPayload {
        /// The event type.
        event_type: EventType,
        /// What went wrong.
        message: String,
    },

    /// The stored type name is not one this build knows.
    #[error("unknown event type {event_type}")]
    UnknownEventType {
        /// The unrecognised name.
        event_type: String,
    },
}

/// Migrates one event payload forward by exactly one schema version.
///
/// Upcasters work on the serialized form rather than on typed structs, because
/// the *old* struct no longer exists in the codebase once a version is
/// superseded — which is the whole point of not keeping historical types around.
pub trait Upcaster: Send + Sync + std::fmt::Debug {
    /// Which event type this migrates.
    fn event_type(&self) -> EventType;

    /// The version it reads.
    fn reads_version(&self) -> SchemaVersion;

    /// The version it writes. Must be `reads_version() + 1`.
    fn writes_version(&self) -> SchemaVersion;

    /// Migrate one payload.
    ///
    /// # Errors
    ///
    /// Returns a message describing why the payload could not be migrated.
    fn upcast(&self, payload: Value) -> Result<Value, String>;
}

/// The set of upcasters this build knows about.
///
/// Lookup is keyed by `(event type, from version)`, so a chain v1 → v2 → v3 is
/// applied one step at a time and a missing middle step is an explicit error
/// rather than a silent skip.
#[derive(Debug, Default)]
pub struct UpcasterRegistry {
    by_type_and_version: BTreeMap<(String, u32), Box<dyn Upcaster>>,
    current_versions: BTreeMap<String, SchemaVersion>,
}

impl UpcasterRegistry {
    /// The registry this build ships with.
    ///
    /// Empty: every event type is still at v1, so no payload needs migrating.
    /// Adding a v2 of any event type means registering its upcaster here and
    /// raising that type's current version.
    #[must_use]
    pub fn builtin() -> Self {
        Self::default()
    }

    /// Register an upcaster.
    ///
    /// # Panics
    ///
    /// Panics if the upcaster does not advance exactly one version, or if one is
    /// already registered for the same `(type, from version)`. Both are
    /// programming errors in this build, not runtime conditions.
    pub fn register(&mut self, upcaster: Box<dyn Upcaster>) {
        let event_type = upcaster.event_type();
        let from = upcaster.reads_version();
        let to = upcaster.writes_version();
        assert_eq!(
            to.get(),
            from.get() + 1,
            "an upcaster must advance exactly one version ({from} -> {to} for {event_type})"
        );
        let key = (event_type.as_str().to_owned(), from.get());
        assert!(
            self.by_type_and_version.insert(key, upcaster).is_none(),
            "duplicate upcaster for {event_type} at {from}"
        );
        let current = self
            .current_versions
            .entry(event_type.as_str().to_owned())
            .or_insert(to);
        *current = (*current).max(to);
    }

    /// The newest version this build understands for `event_type`.
    #[must_use]
    pub fn current_version(&self, event_type: &EventType) -> SchemaVersion {
        self.current_versions
            .get(event_type.as_str())
            .copied()
            .unwrap_or(SchemaVersion::V1)
    }

    /// Migrate a stored payload forward to the current version.
    ///
    /// # Errors
    ///
    /// Returns [`EventDecodeError::FutureVersion`] when the stored version is
    /// newer than this build understands, [`EventDecodeError::MissingUpcaster`]
    /// when the chain has a gap, and [`EventDecodeError::UpcastFailed`] when an
    /// upcaster cannot migrate the payload.
    pub fn upcast_to_current(
        &self,
        event_type: &EventType,
        stored_version: SchemaVersion,
        mut payload: Value,
    ) -> Result<Value, EventDecodeError> {
        let current = self.current_version(event_type);
        if stored_version > current {
            return Err(EventDecodeError::FutureVersion {
                event_type: event_type.clone(),
                stored: stored_version,
                current,
            });
        }
        let mut version = stored_version;
        while version < current {
            let key = (event_type.as_str().to_owned(), version.get());
            let upcaster = self.by_type_and_version.get(&key).ok_or_else(|| {
                EventDecodeError::MissingUpcaster {
                    event_type: event_type.clone(),
                    from: version,
                    to: current,
                }
            })?;
            payload =
                upcaster
                    .upcast(payload)
                    .map_err(|message| EventDecodeError::UpcastFailed {
                        event_type: event_type.clone(),
                        from: version,
                        message,
                    })?;
            version = upcaster.writes_version();
        }
        Ok(payload)
    }

    /// Read a stored `(type, version, payload)` triple into a [`DomainEvent`].
    ///
    /// # Errors
    ///
    /// Returns an [`EventDecodeError`] describing why the event could not be
    /// read.
    pub fn decode(
        &self,
        event_type: &EventType,
        stored_version: SchemaVersion,
        payload: Value,
    ) -> Result<DomainEvent, EventDecodeError> {
        let current = self.upcast_to_current(event_type, stored_version, payload)?;
        // `DomainEvent` is adjacently tagged, so reattaching the type name is
        // all that is needed to reach the typed representation.
        let tagged = serde_json::json!({ "type": event_type.as_str(), "data": current });
        serde_json::from_value(tagged).map_err(|e| {
            let message = e.to_string();
            if message.contains("unknown variant") {
                EventDecodeError::UnknownEventType {
                    event_type: event_type.as_str().to_owned(),
                }
            } else {
                EventDecodeError::MalformedPayload {
                    event_type: event_type.clone(),
                    message,
                }
            }
        })
    }

    /// Split a [`DomainEvent`] into the payload half of its stored form.
    ///
    /// # Errors
    ///
    /// Returns [`EventDecodeError::MalformedPayload`] if the payload cannot be
    /// serialized, which would indicate a broken `Serialize` implementation.
    ///
    /// Written to bytes and read back, rather than serialized into a
    /// [`Value`] directly: the same JSON, but the derived serializer of an
    /// enum of this many variants into a `Value` takes a stack frame of
    /// some 78 KiB in a debug build, which the writer's does not, and an
    /// event is committed from deep within a turn's polled future.
    pub fn encode(event: &DomainEvent) -> Result<Value, EventDecodeError> {
        let malformed = |e: serde_json::Error| EventDecodeError::MalformedPayload {
            event_type: event.event_type(),
            message: e.to_string(),
        };
        let bytes = serde_json::to_vec(event).map_err(malformed)?;
        let mut tagged: Value = serde_json::from_slice(&bytes).map_err(malformed)?;
        Ok(tagged.get_mut("data").map_or(Value::Null, Value::take))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::payload::{ContentRef, TurnCompleted, UserMessageReceived};
    use crate::ids::TurnId;
    use crate::session::{LoopOutcome, TurnStatus};

    fn sample() -> DomainEvent {
        DomainEvent::UserMessageReceived(UserMessageReceived {
            files: Vec::new(),
            integration_prompt: None,
            integration_prompt_answer: None,
            content: ContentRef::inline("hello").unwrap(),
            attachments: Vec::new(),
        })
    }

    #[test]
    fn encode_then_decode_round_trips_at_the_current_version() {
        let registry = UpcasterRegistry::builtin();
        let event = sample();
        let payload = UpcasterRegistry::encode(&event).unwrap();
        let decoded = registry
            .decode(&event.event_type(), SchemaVersion::V1, payload)
            .unwrap();
        assert_eq!(decoded, event);
    }

    #[test]
    fn the_builtin_registry_is_empty_because_everything_is_v1() {
        let registry = UpcasterRegistry::builtin();
        assert_eq!(
            registry.current_version(&sample().event_type()),
            SchemaVersion::V1
        );
    }

    /// A stand-in for a real future schema change: v1 of
    /// `session.user_message.received` had no `content.kind` discriminant and
    /// stored a bare string.
    #[derive(Debug)]
    struct MessageV1ToV2;

    impl Upcaster for MessageV1ToV2 {
        fn event_type(&self) -> EventType {
            EventType::new("session.user_message.received").unwrap()
        }
        fn reads_version(&self) -> SchemaVersion {
            SchemaVersion::new(1)
        }
        fn writes_version(&self) -> SchemaVersion {
            SchemaVersion::new(2)
        }
        fn upcast(&self, payload: Value) -> Result<Value, String> {
            let text = payload
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| "v1 payload had no string `content`".to_owned())?;
            Ok(serde_json::json!({ "content": { "kind": "INLINE", "text": text } }))
        }
    }

    #[test]
    fn a_historical_payload_is_migrated_on_read_not_rewritten_in_storage() {
        let mut registry = UpcasterRegistry::builtin();
        registry.register(Box::new(MessageV1ToV2));

        let event_type = EventType::new("session.user_message.received").unwrap();
        assert_eq!(registry.current_version(&event_type), SchemaVersion::new(2));

        // Bytes as they would have been written by an older build.
        let stored = serde_json::json!({ "content": "hello" });
        let decoded = registry
            .decode(&event_type, SchemaVersion::new(1), stored.clone())
            .unwrap();
        assert_eq!(decoded, sample());

        // The stored value itself is untouched; migration happened on read.
        assert_eq!(stored, serde_json::json!({ "content": "hello" }));
    }

    #[test]
    fn a_gap_in_the_chain_is_an_error_not_a_silent_skip() {
        #[derive(Debug)]
        struct V2ToV3;
        impl Upcaster for V2ToV3 {
            fn event_type(&self) -> EventType {
                EventType::new("turn.completed").unwrap()
            }
            fn reads_version(&self) -> SchemaVersion {
                SchemaVersion::new(2)
            }
            fn writes_version(&self) -> SchemaVersion {
                SchemaVersion::new(3)
            }
            fn upcast(&self, payload: Value) -> Result<Value, String> {
                Ok(payload)
            }
        }

        let mut registry = UpcasterRegistry::builtin();
        registry.register(Box::new(V2ToV3));
        let event_type = EventType::new("turn.completed").unwrap();

        let err = registry
            .upcast_to_current(&event_type, SchemaVersion::new(1), serde_json::json!({}))
            .unwrap_err();
        assert!(matches!(err, EventDecodeError::MissingUpcaster { from, .. } if from.get() == 1));
    }

    #[test]
    fn a_payload_from_a_newer_build_is_refused_rather_than_guessed() {
        let registry = UpcasterRegistry::builtin();
        let event_type = EventType::new("turn.completed").unwrap();
        let err = registry
            .decode(&event_type, SchemaVersion::new(9), serde_json::json!({}))
            .unwrap_err();
        assert!(matches!(err, EventDecodeError::FutureVersion { .. }));
    }

    #[test]
    fn an_unknown_event_type_is_reported_as_such() {
        let registry = UpcasterRegistry::builtin();
        let event_type = EventType::new("nonexistent.thing").unwrap();
        let err = registry
            .decode(&event_type, SchemaVersion::V1, serde_json::json!({}))
            .unwrap_err();
        assert!(matches!(err, EventDecodeError::UnknownEventType { .. }));
    }

    #[test]
    fn a_malformed_payload_is_reported_with_its_type() {
        let registry = UpcasterRegistry::builtin();
        let event = DomainEvent::TurnCompleted(TurnCompleted {
            turn_id: TurnId::generate(),
            status: TurnStatus::Completed,
            outcome: LoopOutcome::TurnComplete,
            ending: None,
            usage: None,
        });
        let err = registry
            .decode(
                &event.event_type(),
                SchemaVersion::V1,
                serde_json::json!({ "turn_id": 5 }),
            )
            .unwrap_err();
        assert!(matches!(err, EventDecodeError::MalformedPayload { .. }));
    }

    #[test]
    #[should_panic(expected = "advance exactly one version")]
    fn an_upcaster_that_skips_versions_is_rejected() {
        #[derive(Debug)]
        struct Skipper;
        impl Upcaster for Skipper {
            fn event_type(&self) -> EventType {
                EventType::new("turn.completed").unwrap()
            }
            fn reads_version(&self) -> SchemaVersion {
                SchemaVersion::new(1)
            }
            fn writes_version(&self) -> SchemaVersion {
                SchemaVersion::new(3)
            }
            fn upcast(&self, payload: Value) -> Result<Value, String> {
                Ok(payload)
            }
        }
        UpcasterRegistry::builtin().register(Box::new(Skipper));
    }
}
