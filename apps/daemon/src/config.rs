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
    /// How long a session goes without work before the daemon consolidates
    /// it, or `None` for never.
    ///
    /// **Provisional.** Thirty minutes is long enough that a person pausing to
    /// read is not interrupted by a consolidation, and short enough that a
    /// session left open overnight is remembered by morning.
    pub idle_consolidation: Option<std::time::Duration>,
    /// How often a serving daemon sweeps the stored grants, or `None` for
    /// only at start.
    ///
    /// **Provisional.** Five minutes is frequent enough that the ledger lags
    /// a grant's expiry by little, since the check at use refuses it already,
    /// and rare enough that a sweep costs nothing measurable.
    pub grant_sweep: Option<std::time::Duration>,
    /// How often a serving daemon asks whether a mining pass is due, or
    /// `None` for never. A pass is due once a day, so this bounds how late one
    /// runs after it falls due, and the first ask is when serving begins: a
    /// daemon started after a day without a pass mines then.
    ///
    /// **Provisional.** An hour is late enough to cost nothing and early
    /// enough that a pass falling due overnight runs before morning.
    pub mining: Option<std::time::Duration>,
    /// The effective configuration the host read at its start, which
    /// `config.inspect` answers. Empty by default: a daemon built by a
    /// library's caller or a test was given no files, and says it looked at
    /// none.
    pub configuration: std::sync::Arc<oath_runtime::effective::Inspection>,
    /// The watch of the files the host read at its start, which it looks
    /// at again and tells its clients: `None` for a daemon given no files, as a
    /// library's or a test's is.
    pub watch: Option<oath_runtime::effective::Watch>,
    /// How often a serving daemon looks again, or `None` for only when a
    /// client asks: [`oath_runtime::effective::WATCH_EVERY`] by default.
    pub watch_every: Option<std::time::Duration>,
}

/// The daemon's log, under the host's state directory `state`:
/// `log/daemon.log`, which `oath daemon status` names.
#[must_use]
pub fn log_path(state: &std::path::Path) -> PathBuf {
    state.join("log").join("daemon.log")
}

/// The idle-consolidation interval a daemon takes unless told otherwise.
pub const DEFAULT_IDLE_CONSOLIDATION: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// The grant sweep's interval a daemon takes unless told otherwise.
pub const DEFAULT_GRANT_SWEEP: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// How often a daemon asks whether mining is due, unless told otherwise.
pub const DEFAULT_MINING_CHECK: std::time::Duration = std::time::Duration::from_secs(60 * 60);

impl DaemonConfig {
    /// A configuration serving `endpoint` from `data_dir`.
    pub fn new(endpoint: Endpoint, data_dir: impl Into<PathBuf>, runtime: RuntimeConfig) -> Self {
        Self {
            endpoint,
            data_dir: data_dir.into(),
            runtime,
            server_name: "oath".to_owned(),
            live_buffer: 256,
            idle_consolidation: Some(DEFAULT_IDLE_CONSOLIDATION),
            grant_sweep: Some(DEFAULT_GRANT_SWEEP),
            mining: Some(DEFAULT_MINING_CHECK),
            configuration: std::sync::Arc::default(),
            watch: None,
            watch_every: Some(oath_runtime::effective::WATCH_EVERY),
        }
    }
}
