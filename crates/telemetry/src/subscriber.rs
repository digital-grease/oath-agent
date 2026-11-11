//! Process-level tracing setup for the applications.
//!
//! Deliberately thin. The design keeps testing, observability, and evaluation
//! as separate concerns, and this is only the third-party plumbing that makes
//! `tracing` output visible — not the observability design.

use tracing_subscriber::EnvFilter;

/// The environment variable that controls log filtering.
///
/// Named for the tool rather than a crate so an operator can set it once.
pub const FILTER_ENV: &str = "OATH_LOG";

/// Install a `tracing` subscriber reading its filter from [`FILTER_ENV`],
/// writing to standard error, every line redacted: never standard output, which
/// is a command's answer, or a protocol's, as `oath acp`'s is ACP's, where
/// anything else written there would be a message its reader cannot parse.
///
/// Safe to call more than once: a second call is a no-op rather than a panic,
/// because an embedded caller may already have installed its own.
pub fn init_tracing(default_directive: &str) {
    init_tracing_scrubbed(default_directive, None);
}

/// As [`init_tracing`], each line also passed through `scrub`: the host's
/// scrubber of every credential value its resolver has handed out.
pub fn init_tracing_scrubbed(default_directive: &str, scrub: Option<crate::log::Scrub>) {
    // `try_init` fails when a subscriber is already installed, which is a
    // legitimate situation for an embedded runtime rather than an error.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter(default_directive))
        .with_target(true)
        .with_writer(crate::log::StderrWriter(scrub))
        .try_init();
}

/// Install a `tracing` subscriber writing to the daemon's log, `log`, and
/// nowhere else: its filter [`FILTER_ENV`]'s, else `directive`, the daemon's
/// `--log`, else [`crate::log::DAEMON_FILTER`]; each line with its time and
/// target, no colour.
///
/// Returns whether it was installed: `false` where a subscriber already was.
pub fn init_daemon_log(
    log: std::sync::Arc<crate::log::RotatingLog>,
    directive: Option<&str>,
) -> bool {
    tracing_subscriber::fmt()
        .with_env_filter(filter(directive.unwrap_or(crate::log::DAEMON_FILTER)))
        .with_target(true)
        .with_ansi(false)
        .with_writer(crate::log::LogWriter(log))
        .try_init()
        .is_ok()
}

fn filter(default_directive: &str) -> EnvFilter {
    EnvFilter::try_from_env(FILTER_ENV)
        .or_else(|_| EnvFilter::try_new(default_directive))
        .unwrap_or_else(|_| EnvFilter::new("warn"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installing_twice_does_not_panic() {
        init_tracing("info");
        init_tracing("debug");
    }
}
