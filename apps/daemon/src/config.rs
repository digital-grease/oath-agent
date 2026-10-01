//! What a daemon needs to know before it starts.

use std::path::PathBuf;

use oath_protocol::transport::Endpoint;
use oath_runtime::RuntimeConfig;

/// A daemon's configuration.
///
/// The design owns layered configuration with provenance, and none of it exists
/// yet. This is the flat set of things the host must supply, carried explicitly
/// so that when 91's loader lands it has something concrete to produce.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Where clients connect.
    pub endpoint: Endpoint,
    /// The directory holding the database and artifacts.
    pub data_dir: PathBuf,
    /// How sessions run.
    ///
    /// **Provisional, and daemon-wide.** One directory and one model source for
    /// every session this daemon hosts. The directory is one workspace root,
    /// shared by every session on it; letting a client name a different
    /// directory per session is not built yet, and per-session model choice is
    /// routing's. Until then, a daemon-wide setting is the same host-supplied
    /// configuration the CLI already takes, in the same place, rather than a
    /// second way to say it.
    pub runtime: RuntimeConfig,
    /// How the server names itself during negotiation. Diagnostics only, never
    /// authority.
    pub server_name: String,
    /// How many live event slots the writer buffers before a subscriber lags.
    ///
    /// **Provisional.** A lagging subscriber is not an error here: the daemon
    /// catches it up from the ledger. The number therefore trades memory against
    /// how often that catch-up runs, and 256 is a few turns' worth of durable
    /// events.
    pub live_buffer: usize,
}

impl DaemonConfig {
    /// A configuration serving `endpoint` from `data_dir`.
    pub fn new(endpoint: Endpoint, data_dir: impl Into<PathBuf>, runtime: RuntimeConfig) -> Self {
        Self {
            endpoint,
            data_dir: data_dir.into(),
            runtime,
            server_name: "oath".to_owned(),
            live_buffer: 256,
        }
    }
}
