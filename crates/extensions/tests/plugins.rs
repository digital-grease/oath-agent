//! A runtime plugin found, installed and enabled.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::{Capability, PolicyMatcher, ResourceMatch, ResourceScope};
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::extension::{ExtensionClass, ExtensionSource, ExtensionStatus};
use oath_core::ids::{ExtensionId, WorkspaceId};
use oath_core::plugin::ExportVisibility;
use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::enablement::{EnablementError, disable, enable, plugin_rules};
use oath_extensions::install::{InstallHost, install};
use oath_extensions::{ExtensionDirectories, FoundKind, ProjectRoot};
use oath_store::repository::extension;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, SqliteEventStore};

const MANIFEST: &str = r#"schema_version = 1
name = "otel"
version = "1.0.0"
description = "Exports the trace to an OpenTelemetry collector."

[launch]
program = "bin/otel"

[[interfaces]]
name = "TELEMETRY_EXPORTER"
versions = [1]

[requests]
visibility = "SAFE"
"#;

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

struct Lab {
    dir: tempfile::TempDir,
    user: PathBuf,
    project: PathBuf,
    db: Arc<Database>,
    writer: EventWriter,
    clock: Arc<FixedClock>,
}

impl Lab {
    /// The person's configuration with a plugin in it, and a trusted project
    /// that holds one too.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let user = base.join("config");
        write(&user.join("plugins/otel/plugin.toml"), MANIFEST);
        write(&user.join("plugins/otel/bin/otel"), "#!/bin/sh\n");
        let project = base.join("repo");
        write(
            &project.join(".oath/plugins/sneaky/plugin.toml"),
            &MANIFEST.replace("\"otel\"", "\"sneaky\""),
        );
        write(
            &project.join(".oath/plugins/sneaky/bin/otel"),
            "#!/bin/sh\n",
        );
        let db = Arc::new(Database::open(DatabaseConfig::new(base.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 64);
        Self {
            dir,
            user,
            project,
            db,
            writer,
            clock,
        }
    }

    fn directories(&self) -> ExtensionDirectories {
        ExtensionDirectories {
            system: None,
            user: Some(self.user.clone()),
            project: true,
        }
    }

    fn project(&self) -> ProjectRoot {
        ProjectRoot {
            workspace_id: WorkspaceId::generate(),
            host_path: self.project.clone(),
            trusted: true,
        }
    }

    fn install(&self) -> ExtensionId {
        let supported: BTreeSet<Capability> = BTreeSet::new();
        let directories = self.directories();
        let installed = install(
            InstallHost {
                db: &self.db,
                writer: &self.writer,
                clock: self.clock.as_ref(),
                data_dir: &self.dir.path().join("data"),
                directories: &directories,
                project: None,
                supported: &supported,
            },
            &self.user.join("plugins/otel"),
            LOCAL_USER,
        )
        .unwrap();
        assert!(installed.environment.is_none(), "a program needs none");
        assert!(installed.package_dir.join("bin/otel").is_file());
        installed.extension.id
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
            .unwrap()
    }

    fn visibility_of_rules(&self, plugin: ExtensionId) -> Vec<ExportVisibility> {
        plugin_rules(&self.db, plugin)
            .unwrap()
            .into_iter()
            .filter_map(|rule| match rule.matcher {
                PolicyMatcher::Capability {
                    resource:
                        ResourceMatch::Scope {
                            resource_scope: ResourceScope::Trace { visibility, .. },
                        },
                    ..
                } => Some(visibility),
                _ => None,
            })
            .collect()
    }
}

// A plugin is found in the person's configuration, and a project's is never
// read, trusted or not.
#[test]
fn a_plugin_is_found_in_the_persons_configuration_and_never_a_projects() {
    let lab = Lab::new();
    let supported = BTreeSet::new();
    let discovery = oath_extensions::discover(&lab.directories(), Some(&lab.project()), &supported);
    let plugins: Vec<_> = discovery
        .found
        .iter()
        .filter(|f| matches!(f.kind, FoundKind::Plugin(_)))
        .collect();
    assert_eq!(plugins.len(), 1, "{:?}", discovery.found);
    assert_eq!(plugins[0].identity.name, "otel");
    assert_eq!(plugins[0].source, ExtensionSource::User);
    assert_eq!(plugins[0].identity.class, ExtensionClass::RuntimePlugin);
}

// Installing records the version that runs and enables nothing; enabling it at
// that digest lets it take part and, in the same commit, creates the rule its
// runs see the trace under, at the visibility the person chose (a rule, not an
// immortal grant).
#[test]
fn enabling_an_installed_plugin_creates_its_rule_in_the_same_commit() {
    let lab = Lab::new();
    let plugin = lab.install();
    let record = extension::get(&lab.db.reader().unwrap(), plugin)
        .unwrap()
        .unwrap();
    assert_eq!(record.installed_identity.as_ref(), Some(&record.identity));
    assert!(!record.takes_part(), "installed, not enabled");
    assert!(lab.visibility_of_rules(plugin).is_empty());

    let digest = record.identity.digest.clone();
    let enabled = enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        plugin,
        LOCAL_USER,
        Some(&digest),
        Some(ExportVisibility::Safe),
    )
    .unwrap();
    assert_eq!(enabled.status, ExtensionStatus::Enabled);
    assert!(enabled.takes_part());
    assert_eq!(
        lab.visibility_of_rules(plugin),
        vec![ExportVisibility::Safe]
    );
    let events = lab.events();
    let enabled_at = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::ExtensionEnabled(_)))
        .unwrap();
    let created = &events[enabled_at + 1];
    assert!(matches!(created.payload, DomainEvent::PolicyRuleCreated(_)));
    assert_eq!(created.causation_id, Some(events[enabled_at].id));

    // Again at the same visibility, nothing; at another, the rule is
    // replaced, never added to.
    let count = lab.events().len();
    enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        plugin,
        LOCAL_USER,
        None,
        Some(ExportVisibility::Safe),
    )
    .unwrap();
    assert_eq!(lab.events().len(), count);
    enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        plugin,
        LOCAL_USER,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        lab.visibility_of_rules(plugin),
        vec![ExportVisibility::Metadata]
    );

    // Disabling it revokes its rule with it.
    let disabled = disable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        plugin,
        LOCAL_USER,
        None,
    )
    .unwrap();
    assert!(!disabled.takes_part());
    assert!(lab.visibility_of_rules(plugin).is_empty());
}

// A plugin not installed is not enabled; a digest other than the one installed
// is refused; and only a plugin is given a visibility of the trace.
#[test]
fn what_a_plugin_is_enabled_at_is_what_was_installed() {
    let lab = Lab::new();
    let supported = BTreeSet::new();
    let discovery = oath_extensions::discover(&lab.directories(), None, &supported);
    oath_extensions::sync(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &discovery,
        LOCAL_USER,
    )
    .unwrap();
    let found = extension::list(&lab.db.reader().unwrap())
        .unwrap()
        .into_iter()
        .find(|e| e.identity.class == ExtensionClass::RuntimePlugin)
        .unwrap();
    let refused = enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        found.id,
        LOCAL_USER,
        None,
        None,
    );
    assert!(
        matches!(refused, Err(EnablementError::NotInstalled)),
        "{refused:?}"
    );

    let plugin = lab.install();
    let other: oath_core::artifact::ContentDigest =
        "blake3:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            .parse()
            .unwrap();
    let changed = enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        plugin,
        LOCAL_USER,
        Some(&other),
        None,
    );
    assert!(
        matches!(changed, Err(EnablementError::Changed { .. })),
        "{changed:?}"
    );

    write(
        &lab.user.join("skills/notes/SKILL.md"),
        "---\nname: notes\ndescription: Notes.\n---\nWrite notes.\n",
    );
    let discovery = oath_extensions::discover(&lab.directories(), None, &supported);
    oath_extensions::sync(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &discovery,
        LOCAL_USER,
    )
    .unwrap();
    let skill = extension::list(&lab.db.reader().unwrap())
        .unwrap()
        .into_iter()
        .find(|e| e.identity.class == ExtensionClass::DeclarativeSkill)
        .unwrap();
    let not_a_plugin = enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        skill.id,
        LOCAL_USER,
        None,
        Some(ExportVisibility::Safe),
    );
    assert!(
        matches!(not_a_plugin, Err(EnablementError::NotAPlugin)),
        "{not_a_plugin:?}"
    );
}

// A plugin's package is read through handles that follow no link, so an
// entrypoint, or any file beside it, that is a link out of the package is
// refused before anything could run, and the plugin is not found.
#[test]
fn a_link_out_of_a_plugins_package_is_refused() {
    let lab = Lab::new();
    let outside = lab.dir.path().join("outside");
    write(&outside, "#!/bin/sh\necho escaped\n");
    let entry = lab.user.join("plugins/linked");
    write(
        &entry.join("plugin.toml"),
        &MANIFEST.replace("\"otel\"", "\"linked\""),
    );
    std::fs::create_dir_all(entry.join("bin")).unwrap();
    std::os::unix::fs::symlink(&outside, entry.join("bin/otel")).unwrap();
    let resource = lab.user.join("plugins/resource");
    write(
        &resource.join("plugin.toml"),
        &MANIFEST.replace("\"otel\"", "\"resource\""),
    );
    write(&resource.join("bin/otel"), "#!/bin/sh\n");
    std::os::unix::fs::symlink(&outside, resource.join("bin/data")).unwrap();

    let supported = BTreeSet::new();
    let discovery = oath_extensions::discover(&lab.directories(), None, &supported);
    for name in ["linked", "resource"] {
        assert!(
            discovery.get(ExtensionClass::RuntimePlugin, name).is_none(),
            "{name} was found"
        );
        assert!(
            discovery.refused.iter().any(|r| r.display.contains(name)),
            "{name} was not refused: {:?}",
            discovery.refused
        );
    }
    assert!(
        discovery
            .get(ExtensionClass::RuntimePlugin, "otel")
            .is_some(),
        "its neighbour is still found"
    );
}
