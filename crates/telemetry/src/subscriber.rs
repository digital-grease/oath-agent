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

/// Install a `tracing` subscriber reading its filter from [`FILTER_ENV`].
///
/// Safe to call more than once: a second call is a no-op rather than a panic,
/// because an embedded caller may already have installed its own.
pub fn init_tracing(default_directive: &str) {
    // `try_init` fails when a subscriber is already installed, which is a
    // legitimate situation for an embedded runtime rather than an error.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter(default_directive))
        .with_target(true)
        .try_init();
}

/// As [`init_tracing`], writing to standard error: for a process whose
/// standard output is a protocol, as `oath acp`'s is ACP's, where anything
/// else written there would be a message its reader cannot parse.
pub fn init_tracing_on_stderr(default_directive: &str) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter(default_directive))
        .with_target(true)
        .with_writer(std::io::stderr)
        .try_init();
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
