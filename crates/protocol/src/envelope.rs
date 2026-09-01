//! Command, response, and event envelopes, and version negotiation.

use serde::{Deserialize, Serialize};

use oath_core::ids::SessionId;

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
    pub const CURRENT: Self = Self { major: 1, minor: 0 };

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
    /// The command's parameters. Typed per method; see [`crate::command::Request`].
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
    pub result: Option<serde_json::Value>,
    /// The error, when it did not. Exactly one of `result` and `error` is set.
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
    pub cursor: Option<EventCursor>,
    /// The public event name.
    ///
    /// And event model: public event names map from internal ones but need not
    /// expose every internal event.
    pub event: String,
    /// Which session the event concerns, when it concerns one.
    pub session_id: Option<SessionId>,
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
    fn only_a_durable_frame_carries_a_cursor() {
        let transient = EventFrame {
            protocol: 1,
            cursor: None,
            event: "agent.output.delta".into(),
            session_id: None,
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
    fn event_names_carry_no_ui_semantics() {
        // `ApprovalRequested(risk=HIGH)`, never `show_red_modal`.
        let frame = EventFrame {
            protocol: 1,
            cursor: None,
            event: "approval.requested".into(),
            session_id: None,
            data: serde_json::json!({ "risk": "HIGH" }),
        };
        for ui_word in ["modal", "color", "colour", "red", "toast", "dialog"] {
            assert!(!frame.event.contains(ui_word));
        }
    }
}
