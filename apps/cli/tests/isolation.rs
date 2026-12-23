//! What a test's command is given of the person's directories: none.
//!
//! Every test runs the binary through `scratch::oath_command`, or
//! `scratch::oath_routed`, which give each of the person's directories a
//! path under `scratch::ABSENT`, a directory that does not exist and that no
//! test can make. Before this was fixed, a command whose test named no
//! configuration directory read the person's own, and `daemon_client` began
//! failing the day a person first ran `oath setup` on the machine the tests run
//! on. These tests hold that no command a test runs can name the person's own
//! directories again.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::scratch::{ABSENT, PERSONS_DIRECTORIES, oath_command, oath_routed};

/// The person's own `variable` directory as the host finds it with nothing
/// set for it: the variable this test process was given, or, for the
/// configuration and data directories, the default under `HOME`.
fn persons_own(variable: &str) -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(variable).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(value));
    }
    let home = PathBuf::from(std::env::var_os("HOME").filter(|v| !v.is_empty())?);
    match variable {
        "XDG_CONFIG_HOME" => Some(home.join(".config")),
        "XDG_DATA_HOME" => Some(home.join(".local/share")),
        "XDG_STATE_HOME" => Some(home.join(".local/state")),
        "XDG_CACHE_HOME" => Some(home.join(".cache")),
        _ => None,
    }
}

// A command run in process and one routed through a daemon are each given,
// for every one of the person's directories, the directory under the
// absent root named for its variable; it is not the person's own, and
// nothing is there.
#[test]
fn a_tests_command_is_given_none_of_the_persons_directories() {
    for (which, command) in [("in process", oath_command()), ("routed", oath_routed())] {
        let given: HashMap<&OsStr, Option<&OsStr>> = command.get_envs().collect();
        for variable in PERSONS_DIRECTORIES {
            let value = given
                .get(OsStr::new(variable))
                .copied()
                .flatten()
                .unwrap_or_else(|| panic!("a command {which} is not given {variable}"));
            assert_eq!(
                Path::new(value),
                Path::new(ABSENT).join(variable),
                "{which}: {variable}"
            );
            if let Some(own) = persons_own(variable) {
                assert!(
                    !Path::new(value).starts_with(&own) && !own.starts_with(value),
                    "{which}: {variable} names the person's {}",
                    own.display()
                );
            }
        }
    }
    assert!(!Path::new(ABSENT).exists(), "{ABSENT} exists");
}

// The binary itself, asked which files it reads as the person's
// configuration, names only files under the absent root, each absent, and
// never one in the person's own configuration directory.
#[test]
fn the_binary_a_test_runs_reads_no_configuration_of_the_persons() {
    let data = crate::scratch::tempdir().unwrap();
    let shown = oath_command()
        .arg("--data-dir")
        .arg(data.path())
        .args(["config", "show", "--json"])
        .output()
        .expect("run oath");
    assert!(
        shown.status.success(),
        "{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    let persons: Vec<&serde_json::Value> = shown["files"]
        .as_array()
        .expect("files")
        .iter()
        .filter(|file| file["layer"] == "PERSON")
        .collect();
    assert!(!persons.is_empty(), "{shown}");
    let absent = Path::new(ABSENT).join("XDG_CONFIG_HOME");
    let own = persons_own("XDG_CONFIG_HOME").map(|dir| dir.join("oath"));
    for file in persons {
        let path = Path::new(file["path"].as_str().expect("a path"));
        assert!(path.starts_with(&absent), "{file}");
        assert_eq!(file["state"], "ABSENT", "{file}");
        if let Some(own) = &own {
            assert!(!path.starts_with(own), "{file}");
        }
    }
}
