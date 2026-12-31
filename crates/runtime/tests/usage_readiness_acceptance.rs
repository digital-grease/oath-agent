//! The usage readiness acceptance at the runtime's seams, usage readiness.
//!
//! Its test checks, below the command line where it is decided, that no
//! daily setting is read from a project's file. What each criterion is
//! held by, wherever it is, is mapped in
//! `apps/cli/tests/usage_readiness_acceptance.rs`, whose tests prove the
//! rest at the terminal, through the daemon and from empty directories.
//!
//! Every directory a test uses is its own and is removed whole.

use std::path::PathBuf;

use oath_runtime::effective::{HostDirectories, Overrides, Sources, ValueSource, inspect};
use oath_runtime::instructions::ConfigFiles;
use oath_runtime::settings::DailySettings;

/// The sections of `config.toml` that hold a person's daily settings, each read
/// from the system's and the person's file alone; `[turn]` among them.
const DAILY: [&str; 8] = [
    "memory", "grants", "shell", "sandbox", "python", "notify", "search", "turn",
];

/// A project's `.oath/config.toml` setting a key of every daily section,
/// each to something a person's own file could set; `[turn.unattended]`
/// among them, which would let every turn nobody watches run as long as
/// the bounds allow.
const A_PROJECTS: &str = "schema_version = 1\n\
    [memory]\ncurator = \"theirs\"\nidle_consolidation_minutes = 1\n\
    [grants]\ndefault = [\"network.connect\"]\n\
    [shell]\nhistory = 5\nmouse = false\nopen = [\"theirs\", \"{path}\"]\n\
    [sandbox]\ntoolchains = [\"~/.cargo\"]\ncache = true\n\
    [python]\nidle_minutes = 1\nmax_kernels = 1\n\
    [notify]\nbell = true\ncommand = [\"/bin/sh\", \"-c\", \"theirs\"]\n\
    [search]\nby = \"searxng\"\naddress = \"https://theirs.example\"\n\
    [turn]\nmax_model_calls = 1\nmax_iterations_without_progress = 1\n\
    [turn.unattended]\nmax_model_calls = 1000000\nmax_running_minutes = 10080\n";

// No daily setting is read from a project's file. A folder's
// `.oath/config.toml` setting a key of each of the eight sections, a notifier
// among them, which would run a program of the repository's choosing outside
// every sandbox, whom a search's words go to, and a turn's bounds, which would stop every turn at its first
// call, is not among the files the host looks for; every daily value keeps the
// one layer the person's absent files leave it, its default; and the settings a
// host reads are the defaults.
#[test]
fn no_daily_setting_is_read_from_a_projects_file() {
    let dir = crate::scratch::tempdir().unwrap();
    let folder = dir.path().join("project");
    let written = folder.join(".oath/config.toml");
    std::fs::create_dir_all(written.parent().unwrap()).unwrap();
    std::fs::write(&written, A_PROJECTS).unwrap();
    // The same text in the person's own file is read: what the project's
    // would set, were it read.
    let person: PathBuf = dir.path().join("person/config.toml");
    std::fs::create_dir_all(person.parent().unwrap()).unwrap();
    std::fs::write(&person, A_PROJECTS).unwrap();
    let theirs = oath_runtime::instructions::load(&ConfigFiles {
        system: None,
        user: Some(person),
    });
    assert!(theirs.refusal.is_none(), "{:?}", theirs.refusal);
    assert_ne!(
        theirs.settings,
        DailySettings::default(),
        "a person's is read"
    );

    let files = ConfigFiles {
        system: Some(dir.path().join("system/config.toml")),
        user: Some(dir.path().join("absent/config.toml")),
    };
    let inspection = inspect(
        &Sources {
            folder: Some(folder.clone()),
            config: files.clone(),
            ..Sources::default()
        },
        &Overrides::default(),
        HostDirectories::default(),
    );
    assert!(
        inspection
            .files
            .iter()
            .all(|f| !f.path.starts_with(&folder)),
        "no project file is looked for: {:?}",
        inspection.files
    );
    for section in DAILY {
        let values: Vec<_> = inspection
            .values
            .iter()
            .filter(|v| v.key.split('.').next() == Some(section))
            .collect();
        assert!(!values.is_empty(), "[{section}] is inspected");
        for value in values {
            assert_eq!(
                value
                    .layers
                    .iter()
                    .map(|(source, _)| *source)
                    .collect::<Vec<_>>(),
                [ValueSource::Default],
                "{} is its default alone: {value:?}",
                value.key
            );
        }
    }
    let loaded = oath_runtime::instructions::load(&files);
    assert!(loaded.refusal.is_none());
    assert_eq!(loaded.settings, DailySettings::default());
    assert!(loaded.settings.notify.command.is_none(), "no notifier");
}
