//! The daemon's log, where it is, and `oath daemon log`.
//!
//! A daemon, however it was started, writes its log to
//! `$XDG_STATE_HOME/oath/log/daemon.log` ([`path`]) and never to its
//! standard output; every other command logs to standard error, at `warn`
//! unless `--log` or `OATH_LOG` says otherwise. Each line, either way,
//! passes through the secret gate's patterns and the scrubber of every
//! credential value the host's resolver has handed out ([`scrub`]). `oath
//! daemon log` prints its last lines, or follows it as it grows, across its
//! rotations; `oath status`, `oath daemon status` and `oath config show`
//! name it, and a command that started a daemon that stopped before
//! serving shows the lines it wrote.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::CliError;

/// How many of its last lines `oath daemon log` prints unless told.
///
/// **Provisional**: a screenful, the start and the last warnings of a
/// working daemon.
pub(crate) const DEFAULT_LINES: usize = 40;

/// How many of the lines a daemon that stopped before serving wrote are
/// shown by the command that started it. **Provisional**: its last few say
/// why it stopped, and the log holds the rest.
pub(crate) const FAILED_START_LINES: usize = 8;

/// How often `oath daemon log --follow` looks for what was written.
const FOLLOW_EVERY: std::time::Duration = std::time::Duration::from_millis(200);

/// Where the daemon working in `data_dir` writes its log: the state
/// directory's `log/daemon.log`, or `None` where there is no state
/// directory. In a test build whose test sets no `XDG_STATE_HOME`, under
/// the data directory instead ([`oath_runtime::log_in_data_for_tests`]).
pub(crate) fn path(data_dir: &Path) -> Option<PathBuf> {
    let state_named = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .is_some_and(|p| p.is_absolute());
    if !state_named && oath_runtime::log_in_data_for_tests() {
        return Some(oath_daemon::config::log_path(data_dir));
    }
    crate::accounts::state_root().map(|state| oath_daemon::config::log_path(&state))
}

/// What each log line passes through after the secret gate's patterns:
/// every credential value this process's resolver has handed out.
pub(crate) fn scrub() -> oath_telemetry::log::Scrub {
    Arc::new(oath_runtime::scrub_handed_out)
}

/// Open the daemon's log, for `oath daemon run` before anything else it
/// does, and make it where its log lines go.
///
/// # Errors
///
/// Why it has no log: no state directory, or one refused. The daemon does
/// not start without one, since a log a person cannot find is no log.
pub(crate) fn open(cli: &crate::Cli) -> Result<Arc<oath_telemetry::log::RotatingLog>, String> {
    let data = oath_store::paths::data_dir(cli.data_dir.clone())
        .ok_or_else(|| "no data directory: set XDG_DATA_HOME or HOME, or --data-dir".to_owned())?;
    let path = path(&data).ok_or_else(|| {
        "the daemon's log has no place: neither XDG_STATE_HOME nor HOME is set".to_owned()
    })?;
    let log = oath_telemetry::log::RotatingLog::open(
        &path,
        oath_telemetry::log::DAEMON_LOG_BOUNDS,
        Some(scrub()),
    )
    .map_err(|error| {
        format!(
            "the daemon's log {} cannot be opened: {error}",
            path.display()
        )
    })?;
    let log = Arc::new(log);
    oath_telemetry::init_daemon_log(Arc::clone(&log), cli.log.as_deref());
    Ok(log)
}

/// `oath daemon log [--follow] [--lines N]`.
pub(crate) fn print(cli: &crate::Cli, follow: bool, lines: usize) -> Result<(), CliError> {
    let data =
        oath_store::paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let Some(path) = path(&data) else {
        return Err(CliError::Usage(
            "the daemon's log has no place: neither XDG_STATE_HOME nor HOME is set".to_owned(),
        ));
    };
    let io = |source| CliError::Io {
        what: path.display().to_string(),
        source,
    };
    let shown = oath_telemetry::log::tail(&path, lines).map_err(io)?;
    if shown.is_empty() && !follow {
        println!("no daemon has logged at {} yet", path.display());
        return Ok(());
    }
    for line in &shown {
        println!("{line}");
    }
    if !follow {
        return Ok(());
    }
    let mut following = oath_telemetry::log::Follow::from_end(&path);
    loop {
        let more = following.read_more().map_err(io)?;
        if !more.is_empty() {
            use std::io::Write as _;
            let mut out = std::io::stdout().lock();
            out.write_all(&more).map_err(io)?;
            out.flush().map_err(io)?;
        }
        std::thread::sleep(FOLLOW_EVERY);
    }
}

/// The lines the log at `path` holds past `from`, its length before a
/// start, at most [`FAILED_START_LINES`] of the last: what a daemon that
/// stopped before serving wrote.
pub(crate) fn since(path: &Path, from: u64) -> Vec<String> {
    let mut reading = oath_telemetry::log::Follow::from(path, from);
    let Ok(bytes) = reading.read_more() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let skip = lines.len().saturating_sub(FAILED_START_LINES);
    lines.into_iter().skip(skip).collect()
}
