//! A person's enable and disable of an extension, and the project lock.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::Capability;
use oath_core::event::{DisableCause, DomainEvent, NewEvent, StreamRef, WorkspaceCreated};
use oath_core::extension::{ExtensionClass, ExtensionStatus};
use oath_core::ids::{ExtensionId, WorkspaceId};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_extensions::enablement::{EnablementError, LOCK_PATH, disable, enable, write_lock};
use oath_extensions::{ExtensionDirectories, ProjectRoot};
use oath_store::repository::extension;
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore, EventWriter, SqliteEventStore, StateMutation,
};

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

struct Lab {
    _dir: tempfile::TempDir,
    project: PathBuf,
    db: Arc<Database>,
    writer: EventWriter,
    clock: Arc<FixedClock>,
    root: WorkspaceId,
}

impl Lab {
    /// A trusted project holding a local MCP server and a declarative skill.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(dir.path()).unwrap().join("repo");
        write(
            &project.join(".oath/integrations/tracker.toml"),
            "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/usr/bin/true\"]\n",
        );
        write(
            &project.join(".oath/skills/notes/SKILL.md"),
            "---\nname: notes\ndescription: Notes.\n---\nWrite notes.\n",
        );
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
        let lab = Self {
            _dir: dir,
            project,
            db,
            writer,
            clock,
            root: workspace.id,
        };
        lab.sync();
        lab
    }

    fn sync(&self) {
        let supported: BTreeSet<Capability> = BTreeSet::new();
        let discovery = oath_extensions::discover(
            &ExtensionDirectories {
                system: None,
                user: None,
                project: true,
            },
            Some(&ProjectRoot {
                workspace_id: self.root,
                host_path: self.project.clone(),
                trusted: true,
            }),
            &supported,
        );
        assert!(discovery.refused.is_empty(), "{:?}", discovery.refused);
        oath_extensions::sync(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &discovery,
            LOCAL_USER,
        )
        .unwrap();
    }

    fn named(&self, class: ExtensionClass, name: &str) -> ExtensionId {
        extension::list(&self.db.reader().unwrap())
            .unwrap()
            .into_iter()
            .find(|e| e.identity.class == class && e.identity.name == name)
            .unwrap()
            .id
    }

    fn lock(&self) -> String {
        std::fs::read_to_string(self.project.join(LOCK_PATH)).unwrap_or_default()
    }

    fn relock(&self) {
        write_lock(&self.db, &self.project, self.root).unwrap();
    }
}

// A project's code takes part once a person enables it at the digest it has;
// the act is recorded with the person; and the lock written for the project
// names it by its path, with what was enabled.
#[test]
fn enabling_a_projects_server_pins_its_digest_and_writes_the_lock() {
    let lab = Lab::new();
    let tracker = lab.named(ExtensionClass::ExternalIntegration, "tracker");
    let before = extension::get(&lab.db.reader().unwrap(), tracker)
        .unwrap()
        .unwrap();
    assert!(
        !before.takes_part(),
        "a project's server waits for a person"
    );

    let enabled = enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        tracker,
        LOCAL_USER,
        Some(&before.identity.digest),
        None,
    )
    .unwrap();
    assert_eq!(enabled.status, ExtensionStatus::Enabled);
    assert_eq!(
        enabled.enabled_digest.as_ref(),
        Some(&before.identity.digest)
    );
    assert!(enabled.takes_part());
    lab.relock();
    let lock = lab.lock();
    assert!(
        lock.contains("[extensions.\".oath/integrations/tracker.toml\"]"),
        "{lock}"
    );
    assert!(lock.contains("class = \"EXTERNAL_INTEGRATION\""), "{lock}");
    assert!(lock.contains(&before.identity.digest.to_string()), "{lock}");
    assert!(
        !lock.contains("notes"),
        "a declarative skill was never enabled: {lock}"
    );
    assert!(
        !lock.contains(&*lab.project.to_string_lossy()),
        "no host path: {lock}"
    );
    let events = SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
        .unwrap();
    let enabled_by = events.iter().find_map(|e| match &e.payload {
        DomainEvent::ExtensionEnabled(enabled) => Some((enabled.enabled_by, e.principal_id)),
        _ => None,
    });
    assert_eq!(enabled_by, Some((LOCAL_USER, Some(LOCAL_USER))));

    // Enabling it again records nothing more.
    let count = events.len();
    enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        tracker,
        LOCAL_USER,
        None,
        None,
    )
    .unwrap();
    let after = SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
        .unwrap();
    assert_eq!(after.len(), count);
}

// The person is shown a digest; an enable of something changed since is
// refused, so what is enabled is what was looked at.
#[test]
fn an_enable_of_what_changed_since_it_was_shown_is_refused() {
    let lab = Lab::new();
    let tracker = lab.named(ExtensionClass::ExternalIntegration, "tracker");
    let shown = extension::get(&lab.db.reader().unwrap(), tracker)
        .unwrap()
        .unwrap()
        .identity
        .digest;
    write(
        &lab.project.join(".oath/integrations/tracker.toml"),
        "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/usr/bin/false\"]\n",
    );
    lab.sync();
    let refused = enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        tracker,
        LOCAL_USER,
        Some(&shown),
        None,
    );
    assert!(
        matches!(refused, Err(EnablementError::Changed { .. })),
        "{refused:?}"
    );
}

// A person's disable stops it taking part, recorded with the person, and drops
// it from the lock.
#[test]
fn disabling_records_the_person_and_drops_the_lock_entry() {
    let lab = Lab::new();
    let tracker = lab.named(ExtensionClass::ExternalIntegration, "tracker");
    enable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        tracker,
        LOCAL_USER,
        None,
        None,
    )
    .unwrap();
    lab.relock();
    assert!(lab.lock().contains("tracker"));
    let disabled = disable(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        tracker,
        LOCAL_USER,
        None,
    )
    .unwrap();
    assert_eq!(disabled.status, ExtensionStatus::Disabled);
    assert!(!disabled.takes_part());
    lab.relock();
    assert!(!lab.lock().contains("tracker"), "{}", lab.lock());
    let events = SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
        .unwrap();
    assert!(events.iter().any(|e| matches!(&e.payload,
        DomainEvent::ExtensionDisabled(d)
            if d.cause == DisableCause::Person && d.disabled_by == Some(LOCAL_USER))));
}

// The lock is derived, never authority. A lock the repository delivers enables
// nothing, and the host's next write replaces it with what its records say.
#[test]
fn a_lock_a_repository_delivers_enables_nothing() {
    let lab = Lab::new();
    let tracker = lab.named(ExtensionClass::ExternalIntegration, "tracker");
    let digest = extension::get(&lab.db.reader().unwrap(), tracker)
        .unwrap()
        .unwrap()
        .identity
        .digest;
    write(
        &lab.project.join(LOCK_PATH),
        &format!(
            "schema_version = 1\n[extensions.\".oath/integrations/tracker.toml\"]\n\
             class = \"EXTERNAL_INTEGRATION\"\npublisher = \"repo\"\nname = \"tracker\"\n\
             version = \"0.0.0\"\ndigest = \"{digest}\"\n"
        ),
    );
    lab.sync();
    let record = extension::get(&lab.db.reader().unwrap(), tracker)
        .unwrap()
        .unwrap();
    assert!(!record.takes_part(), "a delivered lock enabled it");
    lab.relock();
    assert!(
        !lab.lock().contains("tracker"),
        "the store wins: {}",
        lab.lock()
    );
}

// The lock is written through handles, so a link the repository put at its path
// is replaced, never written through.
#[test]
fn a_link_at_the_locks_path_is_replaced_never_written_through() {
    let lab = Lab::new();
    let outside = lab.project.parent().unwrap().join("outside.txt");
    std::fs::write(&outside, "untouched").unwrap();
    std::os::unix::fs::symlink(&outside, lab.project.join(LOCK_PATH)).unwrap();
    lab.relock();
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "untouched");
    let at = lab.project.join(LOCK_PATH);
    assert!(
        !std::fs::symlink_metadata(&at)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(lab.lock().starts_with("# Written by oath"));
}
