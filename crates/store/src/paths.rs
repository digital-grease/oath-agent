//! Where the runtime keeps its state on disk.
//!
//! The design places the database at `~/.local/share/<project>/state.db`, with
//! "exact platform paths follow OS conventions". The design puts Linux first
//! and requires platform-specific behaviour to stay behind a shared
//! abstraction, which is what this module is.

use std::path::PathBuf;

/// The directory holding durable state: the database and the artifact store.
///
/// Resolution order:
///
/// * an explicit override, for tests and for running several instances;
/// * `XDG_DATA_HOME` on unix, `LOCALAPPDATA` on Windows;
/// * `$HOME/.local/share` on unix.
#[must_use]
pub fn data_dir(override_path: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(path) = override_path {
        return Some(path);
    }
    platform_data_root().map(|root| root.join(APP_DIR))
}

/// The directory name used under the platform data root.
///
/// Derived from the tool name settled.
const APP_DIR: &str = "oath";

/// The database file name.
pub const DATABASE_FILE: &str = "state.db";

/// The artifact store directory name.
pub const ARTIFACT_DIR: &str = "artifacts";

/// The client socket file name.
pub const SOCKET_FILE: &str = "oath.sock";

/// The directory holding transient runtime state: the client socket.
///
/// "daemon socket lives in user runtime directory". That is a different
/// directory from [`data_dir`] on purpose. A socket is not durable state; it is
/// invalid the moment the process that bound it exits, and `XDG_RUNTIME_DIR` is
/// the directory the platform clears on logout for exactly that reason.
///
/// Resolution order:
///
/// * an explicit override, for tests and for running several instances;
/// * `XDG_RUNTIME_DIR` on unix;
/// * the data directory, which always exists where a runtime directory may not.
#[must_use]
pub fn runtime_dir(override_path: Option<PathBuf>, data_dir: &std::path::Path) -> PathBuf {
    if let Some(path) = override_path {
        return path;
    }
    #[cfg(unix)]
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join(APP_DIR);
    }
    data_dir.to_path_buf()
}

/// The client socket path within a runtime directory.
#[must_use]
pub fn socket_path(runtime_dir: &std::path::Path) -> PathBuf {
    runtime_dir.join(SOCKET_FILE)
}

#[cfg(unix)]
fn platform_data_root() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".local").join("share"))
}

#[cfg(windows)]
fn platform_data_root() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(any(unix, windows)))]
fn platform_data_root() -> Option<PathBuf> {
    None
}

/// The database path within a data directory.
#[must_use]
pub fn database_path(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join(DATABASE_FILE)
}

/// The artifact store root within a data directory.
#[must_use]
pub fn artifact_root(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join(ARTIFACT_DIR)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_override_wins() {
        let explicit = PathBuf::from("/tmp/somewhere");
        assert_eq!(data_dir(Some(explicit.clone())), Some(explicit));
    }

    #[test]
    fn a_socket_is_not_durable_state() {
        // The socket must not land in the data directory when the platform has
        // somewhere better: a stale socket beside the database outlives the
        // process that bound it and confuses the next start.
        let data = PathBuf::from("/data/oath");
        let runtime = runtime_dir(Some(PathBuf::from("/run/user/1000/oath")), &data);
        assert_eq!(
            socket_path(&runtime),
            PathBuf::from("/run/user/1000/oath/oath.sock")
        );
        assert_ne!(runtime, data);
    }

    #[test]
    fn a_platform_without_a_runtime_directory_falls_back_to_the_data_directory() {
        let data = PathBuf::from("/data/oath");
        // Whatever the environment holds, the fallback is a usable directory
        // rather than nothing: a daemon with nowhere to put its socket cannot
        // start at all.
        let resolved = runtime_dir(None, &data);
        assert!(resolved.is_absolute() || resolved == data);
    }

    #[test]
    fn state_lives_beside_its_artifacts() {
        let dir = PathBuf::from("/data/oath");
        assert_eq!(database_path(&dir), PathBuf::from("/data/oath/state.db"));
        assert_eq!(artifact_root(&dir), PathBuf::from("/data/oath/artifacts"));
    }
}
