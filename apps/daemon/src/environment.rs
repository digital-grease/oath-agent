//! The daemon's fixed environment.
//!
//! A daemon runs until stopped, so the environment it starts with is the
//! one it keeps: started from an editor or a shell, it would otherwise
//! carry that moment's variables, an editor's or a project's among them,
//! for its life. Whatever started it, a command, `oath acp`, a person's
//! shell or the user service, its environment is the list below and
//! nothing else ([`fixed`]): the starter gives it no other, and a daemon
//! started with any other gives itself this one before it does anything
//! else, the command line running it again with it.
//!
//! Beside the closed list ([`DAEMON_ENVIRONMENT`], each locale variable
//! `LC_*`), a build for tests keeps the variables its test features read
//! ([`oath_runtime::TEST_BUILD_VARIABLES`], none in a build that serves a
//! person), and every variable a credential binding names, as its
//! `environment` or among the `environment_kept` its token command is given,
//! in the system's or the person's `credentials.toml`: naming one there is
//! the person's consent that the host read it ([`credential_variables`]). A key a person exports in a shell reaches no
//! service; the guide says to store it instead.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::Path;

use oath_core::inference::{CredentialSource, IdentityTokenSource};

/// The variables a daemon keeps, a closed list, beside every `LC_*` set: the
/// person's identity and home, the XDG directories the host reads, the session
/// bus the keyring is reached through, the host's log filter, and where the
/// system's certificate authorities are, so a person's own authority for a
/// local server keeps working (`rustls-native-certs` honours both).
///
/// **Provisional**, list is: no proxy variable is kept, so a daemon reaches the
/// network directly whatever a shell exported.
pub const DAEMON_ENVIRONMENT: &[&str] = &[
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

/// The `PATH` a daemon is given, whatever its starter's was: the system's
/// own directories, so a program the host runs by name is the system's.
pub const DAEMON_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Whether `name` is one a daemon keeps, beside `extra`.
fn kept(name: &OsStr, extra: &BTreeSet<String>) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    DAEMON_ENVIRONMENT.contains(&name)
        || name.starts_with("LC_")
        || oath_runtime::TEST_BUILD_VARIABLES.contains(&name)
        || extra.contains(name)
}

/// The environment a daemon runs with, from `current`: each variable it
/// keeps as `current` has it, `PATH` as [`DAEMON_PATH`], and nothing else.
/// `credentials` are the variables a credential binding names
/// ([`credential_variables`]), or a flag of `oath daemon run`'s.
#[must_use]
pub fn fixed(
    current: impl IntoIterator<Item = (OsString, OsString)>,
    credentials: &BTreeSet<String>,
) -> Vec<(OsString, OsString)> {
    let mut out: Vec<(OsString, OsString)> = current
        .into_iter()
        .filter(|(name, _)| name != "PATH" && kept(name, credentials))
        .collect();
    out.push(("PATH".into(), DAEMON_PATH.into()));
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

/// Whether `current` is exactly [`fixed`]'s environment for it, in any
/// order: a daemon whose environment is gives itself none.
#[must_use]
pub fn is_fixed(
    current: impl IntoIterator<Item = (OsString, OsString)>,
    credentials: &BTreeSet<String>,
) -> bool {
    let mut current: Vec<(OsString, OsString)> = current.into_iter().collect();
    current.sort();
    current == fixed(current.clone(), credentials)
}

/// Every variable a credential binding names, as its `environment` or among
/// its token command's `environment_kept`, in the `credentials.toml` of
/// `directories`, the system's and the person's, read through the host's own
/// reader; a file that does not read names none, and a project's is never
/// read.
#[must_use]
pub fn credential_variables(
    directories: &oath_extensions::discovery::ExtensionDirectories,
) -> BTreeSet<String> {
    use oath_core::config_error::ConfigLayer;
    let mut out = BTreeSet::new();
    for (dir, layer) in [
        (directories.system.as_deref(), ConfigLayer::System),
        (directories.user.as_deref(), ConfigLayer::Person),
    ] {
        let Some(dir) = dir else { continue };
        out.extend(variables_in(&dir.join("credentials.toml"), layer));
    }
    out
}

fn variables_in(path: &Path, layer: oath_core::config_error::ConfigLayer) -> Vec<String> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    if bytes.len() as u64 > oath_extensions::credentials::MAX_CREDENTIALS_BYTES {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let Ok(declared) = oath_extensions::credentials::read_file(path, layer, text) else {
        return Vec::new();
    };
    declared
        .bindings
        .iter()
        .flat_map(|binding| binding.storage_ref.iter())
        .flat_map(|source| match source {
            CredentialSource::Environment { variable } => vec![variable.clone()],
            // One a daemon keeps anyway is not a credential's for being named
            // here too, so what is run without the credentials' variables, the
            // notifier, still has it.
            CredentialSource::AccessCommand(command)
            | CredentialSource::AnthropicFederation {
                identity: IdentityTokenSource::Command(command),
                ..
            } => command
                .environment_kept
                .iter()
                .filter(|name| !DAEMON_ENVIRONMENT.contains(&name.as_str()))
                .cloned()
                .collect(),
            CredentialSource::AnthropicFederation {
                identity: IdentityTokenSource::File { .. },
                ..
            }
            | CredentialSource::Keyring { .. }
            | CredentialSource::Account { .. }
            | CredentialSource::OAuthSession { .. }
            | CredentialSource::ProtectedFile => Vec::new(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        list.iter()
            .map(|(name, value)| ((*name).into(), (*value).into()))
            .collect()
    }

    // A daemon keeps the closed list, every locale variable and the variables a
    // binding names, its `PATH` the system's, and nothing else of its
    // starter's.
    #[test]
    fn a_daemon_keeps_the_fixed_list_and_the_named_credentials_alone() {
        let current = pairs(&[
            ("HOME", "/home/p"),
            ("PATH", "/home/p/.cargo/bin:/usr/bin"),
            ("LC_TIME", "C"),
            ("LANG", "C.UTF-8"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("ANTHROPIC_API_KEY", "sk-named"),
            ("OPENAI_API_KEY", "sk-not-named"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("EDITOR_SESSION", "x"),
            ("HTTPS_PROXY", "http://proxy"),
        ]);
        let named = BTreeSet::from(["ANTHROPIC_API_KEY".to_owned()]);
        let fixed = fixed(current.clone(), &named);
        assert_eq!(
            fixed,
            pairs(&[
                ("ANTHROPIC_API_KEY", "sk-named"),
                ("HOME", "/home/p"),
                ("LANG", "C.UTF-8"),
                ("LC_TIME", "C"),
                ("PATH", DAEMON_PATH),
                ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ])
        );
        assert!(!is_fixed(current, &named));
        assert!(is_fixed(fixed, &named), "a fixed environment is kept");
    }

    // The list is closed: a variable added to it is added here too.
    #[test]
    fn the_daemons_environment_is_a_closed_list() {
        assert_eq!(DAEMON_ENVIRONMENT.len(), 14);
        for name in [
            "HOME",
            "DBUS_SESSION_BUS_ADDRESS",
            "OATH_LOG",
            "SSL_CERT_DIR",
        ] {
            assert!(DAEMON_ENVIRONMENT.contains(&name), "{name}");
        }
        assert_eq!(DAEMON_PATH, "/usr/local/bin:/usr/bin:/bin");
    }

    // The variables kept are those a binding of the system's or the person's
    // file names, read by the host's reader; a file that does not read names
    // none.
    #[test]
    fn a_bindings_variable_is_kept_and_an_unreadable_file_names_none() {
        let dir = tempfile::tempdir().unwrap();
        let (system, user) = (dir.path().join("etc"), dir.path().join("me"));
        std::fs::create_dir_all(&system).unwrap();
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(
            user.join("credentials.toml"),
            "schema_version = 1\n[credentials.anthropic]\ndeployment = \"sonnet\"\n\
             keyring = { service = \"oath\", account = \"anthropic\" }\n\
             environment = \"ANTHROPIC_API_KEY\"\n\
             [credentials.ci]\ndeployment = \"ci\"\ntype = \"CLOUD_IDENTITY\"\n\
             access_token_command = [\"token\"]\n\
             environment_kept = [\"AWS_PROFILE\", \"HOME\"]\n",
        )
        .unwrap();
        std::fs::write(system.join("credentials.toml"), "not toml [").unwrap();
        let other = dir.path().join("big");
        std::fs::create_dir_all(&other).unwrap();
        let mut big = String::from(
            "schema_version = 1\n[credentials.x]\nintegration = \"x\"\nenvironment = \"BIG_TOKEN\"\n",
        );
        while big.len() as u64 <= oath_extensions::credentials::MAX_CREDENTIALS_BYTES {
            big.push_str("# padding past the reader's bound\n");
        }
        std::fs::write(other.join("credentials.toml"), big).unwrap();
        assert!(
            credential_variables(&oath_extensions::discovery::ExtensionDirectories {
                system: None,
                user: Some(other),
                project: false,
            })
            .is_empty(),
            "a file past the reader's bound names none"
        );
        let directories = oath_extensions::discovery::ExtensionDirectories {
            system: Some(system),
            user: Some(user),
            project: true,
        };
        assert_eq!(
            credential_variables(&directories),
            BTreeSet::from(["ANTHROPIC_API_KEY".to_owned(), "AWS_PROFILE".to_owned()]),
            "and a token command's, but for one a daemon keeps anyway"
        );
    }
}
