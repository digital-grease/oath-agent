//! What a trace consumer is allowed to see.
//!
//! The design fixes the four levels and says external telemetry should default
//! to redacted or safe representations. The design adds that private model
//! reasoning is not persisted by default and is never a correctness dependency.

use serde::{Deserialize, Serialize};

use oath_core::sensitivity::Sensitivity;

/// How much of a record a trace consumer may see.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TraceVisibility {
    /// No tracing.
    Off,
    /// Identities, timings, and counts. No content of any kind.
    ///
    /// The default for anything leaving the host, because it is the only level
    /// at which no user content can escape by accident.
    #[default]
    Metadata,
    /// Content the runtime classifies as safe to export.
    Safe,
    /// Everything, including sensitive content. Local diagnosis only.
    Full,
}

impl TraceVisibility {
    /// The strictest classification this level may emit content for.
    ///
    /// Returns `None` when the level emits no content at all.
    #[must_use]
    pub const fn content_ceiling(self) -> Option<Sensitivity> {
        match self {
            Self::Off | Self::Metadata => None,
            Self::Safe => Some(Sensitivity::Normal),
            // Even `Full` stops short of credential-adjacent material: real
            // credentials host-side, and a trace level is not a way to opt out
            // of that.
            Self::Full => Some(Sensitivity::Sensitive),
        }
    }

    /// Whether content classified `sensitivity` may be emitted at this level.
    #[must_use]
    pub fn may_emit(self, sensitivity: Sensitivity) -> bool {
        self.content_ceiling()
            .is_some_and(|ceiling| sensitivity <= ceiling)
    }
}

/// The stand-in emitted in place of content a level may not show.
pub const REDACTED: &str = "[redacted]";

/// Render `content` for a consumer at `visibility`.
///
/// Redaction is a function of the *classification*, not of the content, so a
/// caller cannot talk itself into emitting something by inspecting it first.
#[must_use]
pub fn redact(visibility: TraceVisibility, sensitivity: Sensitivity, content: &str) -> &str {
    if visibility.may_emit(sensitivity) {
        content
    } else {
        REDACTED
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_emits_no_content() {
        // External telemetry defaults to redacted or safe.
        assert_eq!(TraceVisibility::default(), TraceVisibility::Metadata);
        assert_eq!(TraceVisibility::Metadata.content_ceiling(), None);
        assert!(!TraceVisibility::Metadata.may_emit(Sensitivity::PublicMetadata));
    }

    #[test]
    fn credential_adjacent_content_is_never_emitted() {
        // A trace level is not a way to move host credentials into a log. There
        // is no level at which this returns true.
        for level in [
            TraceVisibility::Off,
            TraceVisibility::Metadata,
            TraceVisibility::Safe,
            TraceVisibility::Full,
        ] {
            assert!(
                !level.may_emit(Sensitivity::SecretAdjacent),
                "{level:?} would emit credential-adjacent content"
            );
        }
    }

    #[test]
    fn safe_stops_at_ordinary_content() {
        assert!(TraceVisibility::Safe.may_emit(Sensitivity::Normal));
        assert!(TraceVisibility::Safe.may_emit(Sensitivity::PublicMetadata));
        assert!(!TraceVisibility::Safe.may_emit(Sensitivity::Sensitive));
        assert!(TraceVisibility::Full.may_emit(Sensitivity::Sensitive));
    }

    #[test]
    fn redaction_replaces_rather_than_truncates() {
        assert_eq!(
            redact(TraceVisibility::Full, Sensitivity::Normal, "hello"),
            "hello"
        );
        assert_eq!(
            redact(
                TraceVisibility::Safe,
                Sensitivity::SecretAdjacent,
                "sk-live-abc"
            ),
            REDACTED
        );
        assert_eq!(
            redact(TraceVisibility::Metadata, Sensitivity::Normal, "hello"),
            REDACTED
        );
    }

    #[test]
    fn levels_order_from_least_to_most_revealing() {
        assert!(TraceVisibility::Off < TraceVisibility::Metadata);
        assert!(TraceVisibility::Metadata < TraceVisibility::Safe);
        assert!(TraceVisibility::Safe < TraceVisibility::Full);
    }
}
