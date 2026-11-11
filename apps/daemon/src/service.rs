//! The daemon's user service: `oath daemon install-service` writes it, and a
//! command that needs a daemon and finds none asks the user manager to start it
//! when it is installed.
//!
//! It is sample made concrete: the installed binary's absolute path with
//! `daemon run`, `Delegate=yes`, so the host keeps its sandboxes in its own
//! delegated cgroup and they end with the service, `KillMode=control-group`,
//! `Restart=on-failure` but not after a refused configuration
//! (`RestartPreventExitStatus=3`, [`CONFIGURATION_REFUSED`]) and
//! `WantedBy=default.target`. It sets no `DelegateSubgroup=`, which would move
//! the host below the top of its cgroup, and no `Environment=`: the daemon's
//! fixed environment is its own, applied at its start whatever started it
//! ([`crate::environment`]).

use std::path::{Path, PathBuf};

/// The unit's name.
pub const UNIT: &str = "oath.service";

/// The exit status of a daemon that refused its configuration: the
/// command line's code for it, `3`, which a command that runs a turn ends
/// with too. The unit does not restart a daemon that exited with it, since
/// it would refuse again, and a command that started the service reads it
/// to say so.
pub const CONFIGURATION_REFUSED: u8 = 3;

/// Where the unit file is, under the person's configuration directory:
/// `$XDG_CONFIG_HOME/systemd/user/oath.service`.
#[must_use]
pub fn unit_path(config_home: &Path) -> PathBuf {
    config_home.join("systemd").join("user").join(UNIT)
}

/// Why a unit file cannot be written for an executable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServiceError {
    /// Its path is not absolute.
    #[error("the executable's path {0} is not absolute")]
    NotAbsolute(String),
    /// Its path holds a character a unit file's command line would read
    /// as something else: a quote, a backslash, a specifier's `%`, a
    /// variable's `$`, a control character or one that is not UTF-8.
    #[error(
        "the executable's path {0} holds a character a service's command line would read as \
         something else; install oath at a plainer path"
    )]
    Unquotable(String),
}

/// The unit file for the daemon run by `executable`, an absolute path.
///
/// # Errors
///
/// [`ServiceError`] for a path the unit's command line cannot carry as it
/// is: one a space is the only character to quote in is quoted; one with
/// anything systemd would expand or unescape is refused rather than
/// escaped, so what runs is what the path says.
pub fn unit_file(executable: &Path) -> Result<String, ServiceError> {
    let shown = executable.display().to_string();
    let Some(path) = executable.to_str() else {
        return Err(ServiceError::Unquotable(shown));
    };
    if !executable.is_absolute() {
        return Err(ServiceError::NotAbsolute(shown));
    }
    if path
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\' | '%' | '$' | ';'))
    {
        return Err(ServiceError::Unquotable(shown));
    }
    let command = if path.contains(' ') {
        format!("\"{path}\"")
    } else {
        path.to_owned()
    };
    Ok(format!(
        "# Written by `oath daemon install-service`; `oath daemon uninstall-service`\n\
         # removes it.\n\
         [Unit]\n\
         Description=oath daemon\n\
         \n\
         [Service]\n\
         ExecStart={command} daemon run\n\
         # The host keeps its sandboxes in its own delegated cgroup, so they\n\
         # end with the service.\n\
         Delegate=yes\n\
         KillMode=control-group\n\
         Restart=on-failure\n\
         # A daemon that refuses its configuration would refuse it again.\n\
         RestartPreventExitStatus={CONFIGURATION_REFUSED}\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

/// The lines `wanted` and `found` differ by, each marked `-` for one only
/// `found` holds and `+` for one only `wanted` does, in order: what a
/// person is shown before a different file is written over.
#[must_use]
pub fn difference(found: &str, wanted: &str) -> Vec<String> {
    let (old, new): (Vec<&str>, Vec<&str>) = (found.lines().collect(), wanted.lines().collect());
    // The longest common subsequence of lines, by table: unit files are a
    // few dozen lines.
    let mut table = vec![vec![0usize; new.len() + 1]; old.len() + 1];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            table[i][j] = if old[i] == new[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            i += 1;
            j += 1;
        } else if i < old.len() && (j == new.len() || table[i + 1][j] >= table[i][j + 1]) {
            out.push(format!("-{}", old[i]));
            i += 1;
        } else {
            out.push(format!("+{}", new[j]));
            j += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // The unit runs the installed binary's absolute path with `daemon run`,
    // delegated, its sandboxes ended with it, with no subgroup and no
    // environment of its own.
    #[test]
    fn the_unit_runs_the_installed_daemon_delegated_with_no_environment_of_its_own() {
        let unit = unit_file(Path::new("/home/p/.cargo/bin/oath")).unwrap();
        for line in [
            "ExecStart=/home/p/.cargo/bin/oath daemon run",
            "Delegate=yes",
            "KillMode=control-group",
            "Restart=on-failure",
            "RestartPreventExitStatus=3",
            "WantedBy=default.target",
        ] {
            assert!(unit.lines().any(|l| l == line), "{line} in\n{unit}");
        }
        assert!(!unit.contains("DelegateSubgroup"));
        assert!(!unit.contains("Environment"));
        assert_eq!(
            unit_path(Path::new("/home/p/.config")),
            Path::new("/home/p/.config/systemd/user/oath.service")
        );
    }

    // A path the unit's command line would read otherwise is refused, never
    // escaped; a space alone is quoted.
    #[test]
    fn a_path_the_unit_would_read_otherwise_is_refused() {
        assert_eq!(
            unit_file(Path::new("/opt/my tools/oath"))
                .unwrap()
                .lines()
                .find(|l| l.starts_with("ExecStart="))
                .unwrap(),
            "ExecStart=\"/opt/my tools/oath\" daemon run"
        );
        for path in [
            "/opt/%h/oath",
            "/opt/$HOME/oath",
            "/opt/a\"b/oath",
            "/opt/a\nb",
        ] {
            assert!(
                matches!(unit_file(Path::new(path)), Err(ServiceError::Unquotable(_))),
                "{path:?}"
            );
        }
        assert!(matches!(
            unit_file(Path::new("bin/oath")),
            Err(ServiceError::NotAbsolute(_))
        ));
    }

    #[test]
    fn the_difference_names_each_line_only_one_side_holds() {
        assert_eq!(
            difference("a\nb\nc\n", "a\nx\nc\n"),
            vec!["-b".to_owned(), "+x".to_owned()]
        );
        assert!(difference("a\n", "a\n").is_empty());
    }
}
