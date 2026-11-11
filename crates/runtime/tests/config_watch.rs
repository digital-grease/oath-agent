//! A serving daemon's configuration, looked at again: every file its start
//! read, the profiles, integrations and plugins among them, and each one
//! changed, appeared or disappeared since marked, by its bytes, with the error
//! it would refuse a start with; nothing reloaded.

use std::path::{Path, PathBuf};

use oath_runtime::effective::{FileKind, FileStatus, HostDirectories, Overrides, Sources, Watch};
use oath_runtime::instructions::ConfigFiles;

struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
        let lab = Self {
            dir: crate::scratch::tempdir().unwrap(),
        };
        std::fs::create_dir_all(lab.person()).unwrap();
        lab
    }

    fn person(&self) -> PathBuf {
        self.dir.path().join("config/oath")
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.person().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn sources(&self) -> Sources {
        let person = self.person();
        Sources {
            config: ConfigFiles {
                system: None,
                user: Some(person.join("config.toml")),
            },
            extensions: oath_runtime::extensions::ExtensionDirectories {
                system: None,
                user: Some(person.clone()),
                project: false,
            },
            profiles: oath_runtime::profiles::ProfileDirectories {
                system: None,
                user: Some(person.join("profiles")),
                project: false,
            },
            policy: oath_runtime::policy_files::PolicyDirectories {
                system: None,
                user: Some(person.join("policies")),
                project: false,
            },
            ..Sources::default()
        }
    }
}

const MODELS: &str = "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
                      context_limit = 128000\noutput_limit = 8192\n\
                      [deployments.here]\nmodel = \"plain\"\nprovider = \"scripted\"\n\
                      script = \"/nowhere.json\"\n";

fn changed(watch: &mut Watch) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = watch
        .look()
        .files
        .iter()
        .filter(|f| f.changed)
        .map(|f| f.path.clone())
        .collect();
    out.sort();
    out
}

fn entry<'a>(
    inspection: &'a oath_runtime::effective::Inspection,
    path: &Path,
) -> &'a oath_runtime::effective::InspectedFile {
    inspection
        .files
        .iter()
        .find(|f| f.path == path)
        .unwrap_or_else(|| panic!("{} is not listed", path.display()))
}

// What the start read is listed, the profiles, integrations, runtime plugins'
// manifests and `plugins.toml` among it, each with its digest; and the
// directories name the daemon's log.
#[test]
fn a_starts_files_are_listed_with_the_profiles_integrations_and_plugins() {
    let lab = Lab::new();
    let models = lab.write("models.toml", MODELS);
    let profile = lab.write("profiles/explorer.toml", "not a profile");
    let integration = lab.write("integrations/notes.toml", "schema_version = 1\n");
    let plugin = lab.write("plugins/exporter/plugin.toml", "schema_version = 1\n");
    let plugins = lab.write("plugins.toml", "schema_version = 1\n");
    let log = lab.dir.path().join("state/oath/log/daemon.log");
    let watch = Watch::start(
        lab.sources(),
        Overrides::default(),
        HostDirectories {
            log: Some(log.clone()),
            ..HostDirectories::default()
        },
    );
    let started = watch.started();
    assert_eq!(started.directories.log.as_deref(), Some(log.as_path()));
    for (path, kind) in [
        (&models, FileKind::Models),
        (&profile, FileKind::Profile),
        (&integration, FileKind::Integration),
        (&plugin, FileKind::Plugin),
        (&plugins, FileKind::Plugins),
    ] {
        let file = entry(started, path);
        assert_eq!(file.kind, kind, "{}", path.display());
        assert!(file.digest.is_some(), "{}", path.display());
        assert!(!file.changed, "nothing changed at the start");
    }
    // A profile that does not read is set aside with its reason, as loading
    // it gives one, and refuses no start.
    let refused = entry(started, &profile);
    assert_eq!(refused.status, FileStatus::SetAside);
    assert!(!refused.reasons.is_empty());
    assert!(!refused.refuses_start);
}

// A file whose bytes changed, one that appeared and one that disappeared since
// the start are marked, each noticed alone, by their bytes, not their times: a
// file touched is not changed, and one put back as it was is not either.
// Nothing is reloaded: the start's record is as it was.
#[test]
fn a_file_changed_appeared_or_gone_since_the_start_is_marked_by_its_bytes() {
    let lab = Lab::new();
    let models = lab.write("models.toml", MODELS);
    let credentials = lab.write("credentials.toml", "schema_version = 1\n");
    let leaving = lab.write("profiles/leaving.toml", "schema_version = 1\n");
    // Its directory there already, so a file added to it changes that
    // directory alone.
    std::fs::create_dir_all(lab.person().join("integrations")).unwrap();
    let mut watch = Watch::start(
        lab.sources(),
        Overrides::default(),
        HostDirectories::default(),
    );
    assert!(changed(&mut watch).is_empty());

    // Touched, the same bytes: not changed.
    let file = std::fs::File::options().append(true).open(&models).unwrap();
    file.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
        .unwrap();
    drop(file);
    assert!(changed(&mut watch).is_empty(), "a touch is no change");

    // Its bytes changed, alone; then put back as the start read it.
    std::fs::write(&models, MODELS.replace("8192", "4096")).unwrap();
    assert_eq!(changed(&mut watch), std::slice::from_ref(&models));
    let latest = watch.look().clone();
    assert!(entry(watch.started(), &models).digest != entry(&latest, &models).digest);
    std::fs::write(&models, MODELS).unwrap();
    assert!(
        changed(&mut watch).is_empty(),
        "put back, no longer changed"
    );

    // An integration's file appeared in its directory, alone.
    let integration = lab.write("integrations/notes.toml", "schema_version = 1\n");
    assert_eq!(changed(&mut watch), std::slice::from_ref(&integration));

    // Looked at again with nothing moved: the integration's own `stat` is
    // taken, so what follows is noticed by its directory, not by a file
    // first listed at the last look.
    assert_eq!(changed(&mut watch), std::slice::from_ref(&integration));

    // A profile appeared in its directory, alone; then went again.
    let arriving = lab.write("profiles/arriving.toml", "schema_version = 1\n");
    assert_eq!(changed(&mut watch), [integration.clone(), arriving.clone()]);
    std::fs::remove_file(&arriving).unwrap();
    assert_eq!(changed(&mut watch), std::slice::from_ref(&integration));

    // A profile listed at the start disappeared, alone.
    std::fs::remove_file(&leaving).unwrap();
    assert_eq!(changed(&mut watch), [integration.clone(), leaving.clone()]);
    let latest = watch.look().clone();
    assert_eq!(entry(&latest, &leaving).status, FileStatus::Absent);
    assert_eq!(entry(&latest, &leaving).kind, FileKind::Profile);

    // A file the host looks for gone, another appeared.
    std::fs::remove_file(&credentials).unwrap();
    let config = lab.write("config.toml", "schema_version = 1\n");
    let mut want = vec![integration, leaving, credentials.clone(), config];
    want.sort();
    assert_eq!(changed(&mut watch), want);
    assert_eq!(entry(watch.look(), &credentials).status, FileStatus::Absent);
    assert!(watch.started().files.iter().all(|f| !f.changed));
}

// A profile that appears in the profiles' directory after the start, every
// other file and directory as the last look left it, is marked: the directory
// is watched, so the file it gained is read.
#[test]
fn a_profile_that_appears_after_the_start_is_noticed_by_its_directory() {
    let lab = Lab::new();
    lab.write("models.toml", MODELS);
    // The directory there already, so the file it gains changes it alone,
    // not the person's directory above it.
    std::fs::create_dir_all(lab.person().join("profiles")).unwrap();
    let mut watch = Watch::start(
        lab.sources(),
        Overrides::default(),
        HostDirectories::default(),
    );
    // The first look reads every file once and takes each `stat`; the
    // second finds nothing moved.
    assert!(changed(&mut watch).is_empty());
    assert!(changed(&mut watch).is_empty());

    let arriving = lab.write("profiles/arriving.toml", "schema_version = 1\n");
    assert_eq!(changed(&mut watch), std::slice::from_ref(&arriving));
    let latest = watch.look().clone();
    assert_eq!(entry(&latest, &arriving).kind, FileKind::Profile);
}

// A file that changed and would refuse a start says so, with the error it would
// refuse it with, placed in the file, so the person fixes it before the
// restart.
#[test]
fn a_changed_file_that_would_refuse_a_start_says_why() {
    let lab = Lab::new();
    let models = lab.write("models.toml", MODELS);
    let mut watch = Watch::start(
        lab.sources(),
        Overrides::default(),
        HostDirectories::default(),
    );
    std::fs::write(&models, MODELS.replace("context_limit", "contxt_limit")).unwrap();
    let latest = watch.look().clone();
    let file = entry(&latest, &models);
    assert!(file.changed);
    assert!(file.refuses_start);
    let shown = file.reasons[0].to_string();
    assert!(
        shown.starts_with(&format!("{}:", models.display())),
        "{shown}"
    );
    assert!(shown.contains("context_limit"), "{shown}");
}
