//! Command, response, and event envelopes, and version negotiation.

use serde::{Deserialize, Serialize};

use oath_core::ids::{AgentId, SessionId, TurnId};
use oath_core::time::Timestamp;

use crate::command::Method;
use crate::cursor::EventCursor;
use crate::error::ProtocolError;

/// The protocol version a connection speaks.
///
/// Breaking changes increment major. A server may support a range of older
/// client minors, unknown optional fields are safely ignorable, and unknown
/// *required* semantics cause negotiation failure.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
pub struct ProtocolVersion {
    /// Incremented by a breaking change.
    pub major: u32,
    /// Incremented by a backward-compatible addition.
    pub minor: u32,
}

impl ProtocolVersion {
    /// The version this build speaks.
    ///
    /// Minor 1: `session.prompt` and `session.resume` carry `intent?`, so a
    /// daemon at minor 0, which would ignore it, refuses this client at
    /// `connection.hello` rather than run its unattended turn unbounded.
    pub const CURRENT: Self = Self { major: 1, minor: 1 };

    /// Whether a server at `self` can serve a client at `client`.
    #[must_use]
    pub const fn can_serve(self, client: Self) -> bool {
        // A different major is a different protocol. A newer client minor may
        // rely on semantics this build does not have, so it is refused rather
        // than served incorrectly.
        self.major == client.major && self.minor >= client.minor
    }
}

/// Something a client can do that a server may take advantage of.
///
/// Clients advertise presentation abilities; the server still emits domain
/// events, UI semantics out of them entirely.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ClientCapability {
    /// The client renders Markdown.
    SupportsMarkdown,
    /// The client can display images.
    SupportsImages,
    /// The client can present an approval decision to a person.
    SupportsApprovalUi,
    /// The client can render a diff.
    SupportsDiffUi,
    /// The client can navigate to a file and line.
    SupportsFileNavigation,
}

/// Something a server offers.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ServerCapability {
    /// Durable events can be replayed from a cursor.
    EventReplay,
    /// Artifact bytes can be fetched over the protocol.
    ArtifactFetch,
}

/// The first message on a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Hello {
    /// The version the client speaks.
    pub protocol: ProtocolVersion,
    /// A name for the client, for diagnostics only. Never used for authority.
    pub client_name: String,
    /// What the client can render.
    pub capabilities: Vec<ClientCapability>,
}

/// The server's answer to [`Hello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HelloResult {
    /// The version the connection will use.
    pub protocol: ProtocolVersion,
    /// A name for the server, for diagnostics only.
    pub server_name: String,
    /// What the server offers.
    pub capabilities: Vec<ServerCapability>,
}

/// A client request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CommandEnvelope {
    /// The protocol major version, echoed on every frame so a mismatch is
    /// caught even if negotiation was skipped.
    pub protocol: u32,
    /// A client-chosen identifier, echoed on the response.
    pub id: String,
    /// Which command.
    pub method: Method,
    /// The command's parameters, shaped by the method.
    //
    // The typed forms are `crate::command::Request`; the schema a client reads
    // has no business naming a Rust type.
    pub params: serde_json::Value,
}

/// A server answer to one [`CommandEnvelope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResponseEnvelope {
    /// The protocol major version.
    pub protocol: u32,
    /// The request's identifier.
    pub id: String,
    /// The result, when the command succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// The error, when it did not. Exactly one of `result` and `error` is set.
    ///
    /// Omitted rather than sent as null, because shows a response carrying one
    /// or the other and the struct's own promise is that exactly one is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProtocolError>,
}

/// A server-initiated event frame.
///
/// Token and output deltas may be transient; authoritative completed items are
/// durable. A frame carrying a durable event has a [`EventFrame::cursor`]; a
/// transient one does not, which is what tells a client whether the frame is
/// replayable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EventFrame {
    /// The protocol major version.
    pub protocol: u32,
    /// The client's new position, for durable events only.
    ///
    /// Omitted rather than sent as null: makes *presence* the way a client
    /// tells a replayable frame from a live delta, and a key that is always
    /// there with a null in it is not presence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<EventCursor>,
    /// The public event name.
    ///
    /// A reviewed vocabulary, and an open one. Makes the exposed set a versioned
    /// contract on the sending side, so the generated schema carries the names
    /// this build may emit as `x-known-event-names` metadata and narrowing that
    /// set is a protocol major.
    ///
    /// It is not a closed enumeration, because promotion is additive: a newer
    /// server sends names an older client has never heard of. A name this build
    /// has not been taught is kept rather than rejected, so an additive server
    /// change does not break an older client.
    pub event: crate::event_name::PublicEvent,
    /// Which session the event concerns, when it concerns one.
    ///
    /// Omitted rather than null, for the reason above and because is about a
    /// frame that *carries no session*.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Which turn it belongs to, when it belongs to one.
    ///
    /// Lists UI grouping first among what turns are for, and a client cannot
    /// group by something it is not told.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    /// Which agent's work it records, when it records one's, so a client can
    /// tell the agent its person talks to from the children it delegates. An
    /// agent's identity is already on the wire in the bodies that name one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<AgentId>,
    /// When the host committed the event.
    ///
    /// The commit time rather than the source time (has both): what a client
    /// can order and display is when the host recorded it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<Timestamp>,
    /// The event's payload.
    pub data: serde_json::Value,
}

impl EventFrame {
    /// Whether this frame can be replayed after a reconnect.
    ///
    /// A slow client may miss transient frames; it must never miss a durable
    /// completion.
    #[must_use]
    pub const fn is_durable(&self) -> bool {
        self.cursor.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_different_major_version_cannot_be_served() {
        let server = ProtocolVersion { major: 1, minor: 4 };
        assert!(server.can_serve(ProtocolVersion { major: 1, minor: 0 }));
        assert!(server.can_serve(ProtocolVersion { major: 1, minor: 4 }));
        assert!(!server.can_serve(ProtocolVersion { major: 2, minor: 0 }));
    }

    #[test]
    fn a_newer_client_minor_is_refused_rather_than_half_served() {
        let server = ProtocolVersion { major: 1, minor: 1 };
        assert!(!server.can_serve(ProtocolVersion { major: 1, minor: 9 }));
    }

    #[test]
    fn an_absent_field_is_absent_rather_than_null() {
        // The design makes presence the discriminator between a replayable frame
        // and a live delta, so a key that is always there carrying null defeats
        // it for every client that does not happen to be written in Rust.
        let transient = EventFrame {
            protocol: 1,
            cursor: None,
            event: crate::event_name::PublicEvent::AgentOutputDelta,
            session_id: None,
            turn_id: None,
            agent_id: None,

            recorded_at: None,
            data: serde_json::json!({}),
        };
        let json = serde_json::to_value(&transient).unwrap();
        let object = json.as_object().unwrap();
        assert!(!object.contains_key("cursor"));
        assert!(!object.contains_key("session_id"));

        let answered = ResponseEnvelope {
            protocol: 1,
            id: "cmd_1".into(),
            result: Some(serde_json::json!({})),
            error: None,
        };
        let json = serde_json::to_value(&answered).unwrap();
        assert!(!json.as_object().unwrap().contains_key("error"));
    }

    #[test]
    fn only_a_durable_frame_carries_a_cursor() {
        let transient = EventFrame {
            protocol: 1,
            cursor: None,
            event: crate::event_name::PublicEvent::AgentOutputDelta,
            session_id: None,
            turn_id: None,
            agent_id: None,

            recorded_at: None,
            data: serde_json::json!({ "text": "part" }),
        };
        assert!(!transient.is_durable());

        let durable = EventFrame {
            cursor: Some(EventCursor::from_global_seq(
                oath_core::event::GlobalSeq::FIRST,
            )),
            ..transient
        };
        assert!(durable.is_durable());
    }

    #[test]
    fn a_frame_carries_a_domain_fact_and_no_instruction_about_showing_it() {
        // `ApprovalRequested(risk=HIGH)`, never `show_red_modal`. A word list
        // cannot prove the rule; what it can do is fail loudly if someone
        // reaches for the obvious way to break it. Checked over the whole
        // vocabulary rather than one fixture, because the rule is about every
        // name this protocol can send. Whole words, split on the name's own
        // separators: "answered" holds "red" and says nothing about colour.
        for name in crate::event_name::PublicEvent::ALL {
            for word in name.as_str().split(['.', '_']) {
                for ui_word in ["modal", "color", "colour", "red", "toast", "dialog"] {
                    assert_ne!(
                        word, ui_word,
                        "{name} reads as an instruction about showing it"
                    );
                }
            }
        }
    }
}
