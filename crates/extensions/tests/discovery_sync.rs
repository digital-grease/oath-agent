//! Finding extensions and recording them: what each source yields, what a project may
//! and may not do, names shared across sources, and what a sync records.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::capability::Capability;
use oath_core::event::{DisableCause, DomainEvent, NewEvent, StreamRef, WorkspaceCreated};
use oath_core::extension::{ExtensionClass, ExtensionSource, ExtensionStatus};
use oath_core::ids::{ExtensionId, WorkspaceId};
use oath_core::inference::CredentialStatus;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_extensions::{
    Discovery, ExtensionDirectories, FoundKind, ProjectRoot, Refusal, discover, sync,
};
use oath_store::repository::{credential, extension};
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter, SqliteEventStore,
    StateMutation,
};

struct Lab {
    _dir: tempfile::TempDir,
    system: std::path::PathBuf,
    user: std::path::PathBuf,
    project: std::path::PathBuf,
    db: Arc<Database>,
    writer: EventWriter,
    clock: Arc<FixedClock>,
    root: WorkspaceId,
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn skill_md(name: &str, extra: &str) -> String {
    format!("---\nname: {name}\ndescription: The {name} skill.\n---\nBody of {name}.{extra}\n")
}

const STDIO: &str =
    "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/usr/bin/true\"]\nread = [\"get\"]\n";

fn supported() -> BTreeSet<Capability> {
    ["filesystem.read"]
        .iter()
        .map(|c| c.parse().unwrap())
        .collect()
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let system = dir.path().join("etc");
        let user = dir.path().join("config");
        let project = dir.path().join("My Project");
        for d in [&system, &user, &project] {
            std::fs::create_dir_all(d).unwrap();
        }
        let project = std::fs::canonicalize(&project).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 64);
        let workspace = Workspace {
            id: WorkspaceId::generate(),
            backend: WorkspaceBackendKind::HostDirectory,
            host_path: Some(project.to_string_lossy().into_owned()),
            base_ref: None,
            base_manifest_artifact_id: None,
            parent_workspace_id: None,
            mode: WorkspaceMode::LiveRw,
            owner_agent_id: None,
            status: WorkspaceStatus::Ready,
            created_at: clock.now(),
            ended_at: None,
        };
        writer
            .commit(
                NewEvent::builder(
                    StreamRef::workspace(workspace.id),
                    clock.now(),
                    DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
                )
                .build(),
                vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
            )
            .unwrap();
        Self {
            _dir: dir,
            system,
            user,
            project,
            db,
            writer,
            clock,
            root: workspace.id,
        }
    }

    fn directories(&self) -> ExtensionDirectories {
        ExtensionDirectories {
            system: Some(self.system.clone()),
            user: Some(self.user.clone()),
            project: true,
        }
    }

    fn discover(&self, trusted: bool) -> Discovery {
        discover(
            &self.directories(),
            Some(&ProjectRoot {
                workspace_id: self.root,
                host_path: self.project.clone(),
                trusted,
            }),
            &supported(),
        )
    }

    fn sync(&self, discovery: &Discovery) -> oath_extensions::SyncReport {
        sync(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            discovery,
            oath_core::principal::LOCAL_USER,
        )
        .unwrap()
    }

    fn events(&self, id: ExtensionId) -> Vec<DomainEvent> {
        SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_stream(StreamRef::extension(id)))
            .unwrap()
            .into_iter()
            .map(|e| e.payload)
            .collect()
    }

    fn refused(discovery: &Discovery) -> Vec<(&str, &Refusal)> {
        discovery
            .refused
            .iter()
            .map(|r| (r.display.as_str(), &r.refusal))
            .collect()
    }
}

// The system's and the person's skills and integrations are found, each with
// its source, its publisher label, and a display that names no host path.
#[test]
fn system_and_user_extensions_are_found_with_their_sources() {
    let lab = Lab::new();
    write(
        &lab.system.join("skills/audit/SKILL.md"),
        &skill_md("audit", ""),
    );
    write(
        &lab.user.join("skills/review/SKILL.md"),
        &skill_md("review", ""),
    );
    write(&lab.user.join("integrations/github.toml"), STDIO);
    let discovery = lab.discover(false);
    assert!(discovery.refused.is_empty(), "{:?}", discovery.refused);
    let audit = discovery
        .get(ExtensionClass::DeclarativeSkill, "audit")
        .unwrap();
    assert_eq!(audit.source, ExtensionSource::System);
    assert_eq!(audit.identity.publisher, "system");
    assert_eq!(audit.display, "skills/audit");
    let github = discovery
        .get(ExtensionClass::ExternalIntegration, "github")
        .unwrap();
    assert_eq!(github.source, ExtensionSource::User);
    assert_eq!(github.identity.publisher, "user");
    assert_eq!(github.display, "integrations/github.toml");
    assert!(matches!(github.kind, FoundKind::Integration { .. }));
    for found in &discovery.found {
        assert!(!found.display.starts_with('/'), "{}", found.display);
    }
}

// An untrusted project's extensions are not read at all; once trusted they are,
// as PROJECT, with the project's directory name as their publisher label.
#[test]
fn a_projects_extensions_are_read_only_once_it_is_trusted() {
    let lab = Lab::new();
    write(
        &lab.project.join(".oath/skills/local-skill/SKILL.md"),
        &skill_md("local-skill", ""),
    );
    assert!(lab.discover(false).found.is_empty());
    let trusted = lab.discover(true);
    let skill = trusted
        .get(ExtensionClass::DeclarativeSkill, "local-skill")
        .unwrap();
    assert_eq!(skill.source, ExtensionSource::Project);
    assert_eq!(skill.workspace_id, Some(lab.root));
    assert_eq!(skill.identity.publisher, "my-project");
    assert_eq!(skill.display, ".oath/skills/local-skill");
    let no_project = discover(
        &ExtensionDirectories {
            project: false,
            ..lab.directories()
        },
        Some(&ProjectRoot {
            workspace_id: lab.root,
            host_path: lab.project.clone(),
            trusted: true,
        }),
        &supported(),
    );
    assert!(no_project.found.is_empty());
}

// A project's `.oath`, its directories and its extensions are real, never
// links: a link anywhere refuses what it stands for, and nothing is read
// through it.
#[test]
fn a_link_in_a_project_refuses_what_it_stands_for() {
    let outside = tempfile::tempdir().unwrap();
    write(
        &outside.path().join("skills/stolen/SKILL.md"),
        &skill_md("stolen", ""),
    );
    write(&outside.path().join("integrations/x.toml"), STDIO);

    // `.oath` itself a link.
    let lab = Lab::new();
    std::os::unix::fs::symlink(outside.path(), lab.project.join(".oath")).unwrap();
    let discovery = lab.discover(true);
    assert!(discovery.found.is_empty());
    assert!(matches!(
        Lab::refused(&discovery)[..],
        [(".oath", Refusal::NotADirectory(_))]
    ));

    // A skill directory a link, and an integration file a link.
    let lab = Lab::new();
    std::fs::create_dir_all(lab.project.join(".oath/skills")).unwrap();
    std::fs::create_dir_all(lab.project.join(".oath/integrations")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("skills/stolen"),
        lab.project.join(".oath/skills/stolen"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("integrations/x.toml"),
        lab.project.join(".oath/integrations/x.toml"),
    )
    .unwrap();
    let discovery = lab.discover(true);
    assert!(discovery.found.is_empty(), "{:?}", discovery.found);
    assert_eq!(discovery.refused.len(), 2, "{:?}", discovery.refused);

    // A link inside a skill's own directory.
    let lab = Lab::new();
    write(
        &lab.project.join(".oath/skills/inner/SKILL.md"),
        &skill_md("inner", ""),
    );
    std::os::unix::fs::symlink(
        outside.path().join("integrations/x.toml"),
        lab.project.join(".oath/skills/inner/notes.md"),
    )
    .unwrap();
    let discovery = lab.discover(true);
    assert!(discovery.found.is_empty());
    assert!(matches!(
        Lab::refused(&discovery)[..],
        [(".oath/skills/inner", Refusal::Package(_))]
    ));
}

// A project's integration names only paths of its own: its directory within the
// project, its command within that directory or under /usr. A person's own
// integration may name any path.
#[test]
fn a_projects_integration_names_only_paths_of_its_own() {
    let lab = Lab::new();
    let server = lab.project.join("tools/server");
    write(&server.join("run"), "#!/bin/sh\n");
    let outside = tempfile::tempdir().unwrap();
    write(&outside.path().join("run"), "#!/bin/sh\n");
    let config = |command: &Path, directory: Option<&Path>| {
        let mut text = format!(
            "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"{}\"]\n",
            command.display()
        );
        if let Some(d) = directory {
            text.push_str(&format!("directory = \"{}\"\n", d.display()));
        }
        text
    };
    let integrations = lab.project.join(".oath/integrations");
    write(
        &integrations.join("inside.toml"),
        &config(&server.join("run"), Some(&server)),
    );
    write(
        &integrations.join("usr.toml"),
        &config(Path::new("/usr/bin/true"), None),
    );
    write(
        &integrations.join("escape-dir.toml"),
        &config(&outside.path().join("run"), Some(outside.path())),
    );
    write(
        &integrations.join("escape-cmd.toml"),
        &config(&outside.path().join("run"), Some(&server)),
    );
    write(
        &integrations.join("no-dir.toml"),
        &config(&server.join("run"), None),
    );
    write(
        &lab.user.join("integrations/anywhere.toml"),
        &config(&outside.path().join("run"), Some(outside.path())),
    );
    let discovery = lab.discover(true);
    let found: BTreeSet<&str> = discovery
        .found
        .iter()
        .map(|f| f.identity.name.as_str())
        .collect();
    assert_eq!(found, BTreeSet::from(["anywhere", "inside", "usr"]));
    let refused: BTreeSet<&str> = discovery
        .refused
        .iter()
        .map(|r| r.display.as_str())
        .collect();
    assert_eq!(
        refused,
        BTreeSet::from([
            ".oath/integrations/escape-cmd.toml",
            ".oath/integrations/escape-dir.toml",
            ".oath/integrations/no-dir.toml",
        ])
    );
}

// Two extensions of one class and name from different sources are both refused;
// a declarative and an executable skill share the name space. An integration
// may share a skill's name.
#[test]
fn a_name_shared_across_sources_refuses_both() {
    let lab = Lab::new();
    write(
        &lab.system.join("skills/review/SKILL.md"),
        &skill_md("review", ""),
    );
    write(
        &lab.user.join("skills/review/SKILL.md"),
        &skill_md("review", ""),
    );
    write(&lab.user.join("integrations/review.toml"), STDIO);
    let discovery = lab.discover(false);
    assert_eq!(discovery.found.len(), 1);
    assert_eq!(
        discovery.found[0].identity.class,
        ExtensionClass::ExternalIntegration
    );
    assert_eq!(discovery.refused.len(), 2);
    assert!(
        discovery
            .refused
            .iter()
            .all(|r| r.refusal == Refusal::NameTaken("skill"))
    );
}

// "saying so only restricts": a person's `data = "private"` is recorded with
// the integration; a trusted project's file naming the same integration
// unmarked cannot unmark it, since a name shared across sources refuses both
// and leaves nothing of either taking part; a project's own marking is read,
// and only taints (`keeps_private`); and an untrusted project's file is not
// read at all.
#[test]
fn a_project_cannot_unmark_what_its_person_marked_private() {
    let lab = Lab::new();
    let private = format!("{STDIO}data = \"private\"\n");
    write(&lab.user.join("integrations/notes.toml"), &private);
    lab.sync(&lab.discover(false));
    let recorded = extension::find_integration(&lab.db.reader().unwrap(), "notes")
        .unwrap()
        .unwrap();
    assert_eq!(
        recorded.config.data,
        Some(oath_core::extension::DataClass::Private)
    );

    write(&lab.project.join(".oath/integrations/notes.toml"), STDIO);
    let untrusted = lab.discover(false);
    assert_eq!(untrusted.found.len(), 1, "an untrusted project is not read");
    let trusted = lab.discover(true);
    assert!(trusted.found.is_empty(), "{:?}", trusted.found);
    assert_eq!(trusted.refused.len(), 2);
    assert!(
        trusted
            .refused
            .iter()
            .all(|r| r.refusal == Refusal::NameTaken("integration"))
    );

    // A project's own marking is read with it.
    write(&lab.project.join(".oath/integrations/drop.toml"), &private);
    let found = lab.discover(true);
    let drop = found
        .found
        .iter()
        .find(|f| f.identity.name == "drop")
        .expect("found");
    assert_eq!(drop.source, ExtensionSource::Project);
    let FoundKind::Integration { config, .. } = &drop.kind else {
        panic!("an integration")
    };
    assert_eq!(config.data, Some(oath_core::extension::DataClass::Private));
    assert!(!oath_core::extension::keeps_private(
        drop.source,
        config.data
    ));
}

// A first find records `extension.installed`; finding the same again records
// nothing; a new identity records it again on the same record; one removed
// keeps its record and is not found.
#[test]
fn a_sync_records_a_find_once_and_a_change_again() {
    let lab = Lab::new();
    let skill = lab.user.join("skills/review/SKILL.md");
    write(&skill, &skill_md("review", ""));
    write(&lab.user.join("integrations/github.toml"), STDIO);

    let first = lab.sync(&lab.discover(false));
    assert_eq!(first.installed.len(), 2);
    let again = lab.sync(&lab.discover(false));
    assert!(again.installed.is_empty());
    assert_eq!(again.unchanged, 2);

    write(&skill, &skill_md("review", " Changed."));
    let changed = lab.sync(&lab.discover(false));
    assert_eq!(changed.installed.len(), 1);
    let id = changed.installed[0];
    assert!(first.installed.contains(&id), "the same record");
    let events = lab.events(id);
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|e| matches!(e, DomainEvent::ExtensionInstalled(_)))
    );

    let reader = lab.db.reader().unwrap();
    let github = extension::list(&reader)
        .unwrap()
        .into_iter()
        .find(|e| e.identity.name == "github")
        .unwrap();
    let integration = extension::get_integration(&reader, github.id)
        .unwrap()
        .unwrap();
    assert_eq!(integration.name, "github");
    assert_eq!(integration.catalog_version, 0);

    std::fs::remove_dir_all(lab.user.join("skills/review")).unwrap();
    let gone = lab.discover(false);
    assert!(
        gone.get(ExtensionClass::DeclarativeSkill, "review")
            .is_none()
    );
    lab.sync(&gone);
    assert!(
        extension::get(&reader, id).unwrap().is_some(),
        "the record is kept"
    );
}

// A project's integration a person enabled is disabled, in the same commit as
// its new identity, when its digest changes; a project's declarative skill,
// which needs no enable, is not.
#[test]
fn a_projects_enabled_code_is_disabled_when_its_digest_changes() {
    let lab = Lab::new();
    let config = lab.project.join(".oath/integrations/tracker.toml");
    write(
        &config,
        STDIO.replace("/usr/bin/true", "/usr/bin/env").as_str(),
    );
    write(
        &lab.project.join(".oath/skills/notes/SKILL.md"),
        &skill_md("notes", ""),
    );
    let report = lab.sync(&lab.discover(true));
    assert_eq!(report.installed.len(), 2);
    let reader = lab.db.reader().unwrap();
    let mut tracker = extension::list(&reader)
        .unwrap()
        .into_iter()
        .find(|e| e.identity.name == "tracker")
        .unwrap();
    assert!(!tracker.takes_part(), "found is not enabled");

    // A person's enable, as the client method will record it.
    tracker.status = ExtensionStatus::Enabled;
    tracker.enabled_digest = Some(tracker.identity.digest.clone());
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::extension(tracker.id),
                lab.clock.now(),
                DomainEvent::ExtensionEnabled(oath_core::event::ExtensionEnabled {
                    extension_id: tracker.id,
                    identity: tracker.identity.clone(),
                    enabled_by: oath_core::principal::LOCAL_USER,
                    reach: None,
                }),
            )
            .build(),
            vec![StateMutation::RecordExtension(Box::new(tracker.clone()))],
        )
        .unwrap();

    write(
        &config,
        &format!("{STDIO}description = \"changed\"\n").replace("/usr/bin/true", "/usr/bin/env"),
    );
    write(
        &lab.project.join(".oath/skills/notes/SKILL.md"),
        &skill_md("notes", " Changed."),
    );
    let report = lab.sync(&lab.discover(true));
    assert_eq!(report.disabled, [tracker.id]);
    let stored = extension::get(&reader, tracker.id).unwrap().unwrap();
    assert_eq!(stored.status, ExtensionStatus::Disabled);
    assert!(!stored.takes_part());
    assert!(matches!(
        lab.events(tracker.id).last(),
        Some(DomainEvent::ExtensionDisabled(d))
            if d.cause == DisableCause::DigestChanged && d.disabled_by.is_none()
    ));
    let notes = extension::list(&reader)
        .unwrap()
        .into_iter()
        .find(|e| e.identity.name == "notes")
        .unwrap();
    assert_eq!(notes.status, ExtensionStatus::Available);
    assert!(notes.takes_part());
}

// Bindings declared by the system and the person are stored, the local user
// recorded with the first if no session has; a changed one is recorded again
// under its id; one no longer declared is revoked and kept.
#[test]
fn credential_bindings_follow_their_declarations() {
    let lab = Lab::new();
    let file = lab.user.join("credentials.toml");
    write(
        &file,
        "schema_version = 1\n[credentials.github]\nintegration = \"github\"\nenvironment = \"GITHUB_TOKEN\"\n",
    );
    let first = lab.sync(&lab.discover(false));
    assert_eq!(first.bindings_recorded.len(), 1);
    let reader = lab.db.reader().unwrap();
    assert!(
        oath_store::repository::principal::get(&reader, oath_core::principal::LOCAL_USER)
            .unwrap()
            .is_some()
    );
    assert!(lab.sync(&lab.discover(false)).bindings_recorded.is_empty());

    write(
        &file,
        "schema_version = 1\n[credentials.github]\nintegration = \"github\"\nenvironment = \"GH_TOKEN\"\n",
    );
    let changed = lab.sync(&lab.discover(false));
    assert_eq!(changed.bindings_recorded, first.bindings_recorded);

    std::fs::remove_file(&file).unwrap();
    let revoked = lab.sync(&lab.discover(false));
    assert_eq!(revoked.bindings_revoked, first.bindings_recorded);
    let kept = credential::find(&reader, "github").unwrap().unwrap();
    assert_eq!(kept.status, CredentialStatus::Revoked);
    assert!(lab.sync(&lab.discover(false)).bindings_revoked.is_empty());
}

// An integration's file that is not TOML is refused, naming its file, line and
// column, quoting nothing of it.
#[test]
fn an_integration_file_that_is_not_toml_is_refused_at_its_line() {
    let lab = Lab::new();
    let path = lab.user.join("integrations/github.toml");
    write(&path, "schema_version = 1\n[server\nSECRET-TEXT\n");
    let discovery = lab.discover(false);
    assert!(discovery.found.is_empty());
    let shown = discovery.refused[0].refusal.to_string();
    assert!(shown.contains("integrations/github.toml:2:"), "{shown}");
    assert!(!shown.contains("SECRET-TEXT"), "{shown}");
}

// An unknown key in an integration warns, naming the file and key, and the
// integration is still found.
#[test]
fn an_unknown_key_warns_and_does_not_refuse() {
    let lab = Lab::new();
    write(
        &lab.user.join("integrations/github.toml"),
        &format!("{STDIO}colour = \"blue\"\n"),
    );
    let discovery = lab.discover(false);
    assert_eq!(discovery.found.len(), 1);
    // The file's absolute path, its line and column, the key, and the nearest
    // known one where there is one.
    let [warning] = &discovery.warnings[..] else {
        panic!("one warning: {:?}", discovery.warnings);
    };
    assert!(warning.contains("integrations/github.toml:"), "{warning}");
    let line = STDIO.lines().count() + 1;
    assert!(
        warning.ends_with(&format!(":{line}:1: unknown key \"colour\"")),
        "{warning}"
    );
}
