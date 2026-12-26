//! The environment a program the host itself runs is given.
//!
//! A closed list, each locale variable beside it and a `PATH` that is the
//! system's own, whatever started the host: what a daemon gives itself for its
//! life, and what a person's token command ([`crate::token_command`]) is given
//! with the variables its binding names. A sandbox's environment is not this:
//! it is its spec's.

use std::ffi::OsString;

/// The variables kept, a closed list, beside every `LC_*` set: the person's
/// identity and home, the XDG directories the host reads, the session bus the
/// keyring is reached through, the host's log filter, and where the system's
/// certificate authorities are, so a person's own authority for a local server
/// keeps working (`rustls-native-certs` honours both).
///
/// **Provisional**, as a list: no proxy variable is kept, so what is run
/// reaches the network directly whatever a shell exported.
pub const HOST_ENVIRONMENT: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "LANG",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "OATH_LOG",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// The `PATH` given, whatever the starter's was: the system's own
/// directories, so a program the host runs by name is the system's.
pub const HOST_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Whether `name` is on the list, or a locale's.
#[must_use]
pub fn is_kept(name: &str) -> bool {
    HOST_ENVIRONMENT.contains(&name) || name.starts_with("LC_")
}

/// The environment kept of `current`: each variable [`is_kept`] or `also`
/// says is, as `current` has it, `PATH` as [`HOST_PATH`], and nothing else;
/// in order, each name once.
#[must_use]
pub fn kept(
    current: impl IntoIterator<Item = (OsString, OsString)>,
    also: impl Fn(&str) -> bool,
) -> Vec<(OsString, OsString)> {
    let mut out: Vec<(OsString, OsString)> = current
        .into_iter()
        .filter(|(name, _)| {
            name != "PATH"
                && name
                    .to_str()
                    .is_some_and(|name| is_kept(name) || also(name))
        })
        .collect();
    out.push(("PATH".into(), HOST_PATH.into()));
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0);
    out
}
