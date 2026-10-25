//! Runtime plugins: the interfaces a plugin may implement, its runs, and what
//! a telemetry exporter may.
//!
//! A plugin is privileged code a person installed and enabled. These records say
//! what it is, what it agreed to be, and how its run is going; what it may see
//! is a grant its `PluginInstance` holds, decided by the broker like any other.

use serde::{Deserialize, Serialize};

use crate::extension::ExtensionIdentity;
use crate::ids::{ExtensionId, PluginInstanceId, ProcessId};
use crate::time::Timestamp;

/// A plugin interface.
///
/// Closed: an interface joins this list with the host side that serves it, and
/// each is versioned on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PluginInterface {
    /// An observer that renders the trace projection for an outside
    /// collector, which the host sends.
    TelemetryExporter,
}

impl PluginInterface {
    /// The versions of it this host serves, oldest first.
    #[must_use]
    pub const fn served_versions(self) -> &'static [u32] {
        match self {
            Self::TelemetryExporter => &[1],
        }
    }
}

/// An interface at the version a plugin and the host agreed when it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgreedInterface {
    /// The interface.
    pub interface: PluginInterface,
    /// Its version.
    pub version: u32,
}

/// Where a plugin's run is. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PluginInstanceStatus {
    /// Launched, its interface not yet agreed.
    Starting,
    /// Serving its interface.
    Running,
    /// Failing: crashed, hung, answering wrongly, or its output not sent.
    /// Nothing it serves reaches a commit or a turn meanwhile.
    Unhealthy,
    /// Ended, by a stop, a disable, its host's stop or a failure it did not
    /// recover from.
    Stopped,
}

impl PluginInstanceStatus {
    /// Whether the run is over.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped)
    }
}

/// One run of a runtime plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PluginInstance {
    /// Its identity.
    pub id: PluginInstanceId,
    /// The plugin.
    pub extension_id: ExtensionId,
    /// The installed identity it runs.
    pub identity: ExtensionIdentity,
    /// The interfaces it and the host agreed at its start; empty while
    /// [`PluginInstanceStatus::Starting`].
    pub interfaces: Vec<AgreedInterface>,
    /// Where its run is.
    pub status: PluginInstanceStatus,
    /// The process it runs in, once launched.
    pub process_id: Option<ProcessId>,
    /// When it was launched.
    pub started_at: Timestamp,
    /// When it stopped.
    pub ended_at: Option<Timestamp>,
    /// Why it last failed, in the host's words, cut.
    pub failure: Option<String>,
}

/// What a credential binding for the telemetry exporter `plugin`'s
/// destination records as what it is for, so that no integration or
/// deployment, whose names hold no colon, can be handed it.
#[must_use]
pub fn plugin_binding_target(plugin: &str) -> String {
    format!("plugin:{plugin}")
}

/// How much of the trace a telemetry exporter may.
///
/// Closed, and ordered least to most: a plugin is never given `FULL`, which
/// needs explicit policy no build has, so it is not a value here at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExportVisibility {
    /// Identities, kinds, timings, sizes and outcomes; no content.
    Metadata,
    /// Metadata and content redacted for export.
    Safe,
}
