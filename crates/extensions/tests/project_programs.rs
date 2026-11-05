//! A project's local server's program, covered by its integration's digest: the
//! file its `command[0]` resolves to in the project, each argument naming a
//! file of its `directory`, and each file its `pin` names, each read through
//! no-follow handles; a change to any of them disables the integration, a
//! launch's check naming the file; a command under `/usr` is not digested; and
//! a link among them refuses the integration.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::Capability;
use oath_core::event::{DisableCause, DomainEvent, NewEvent, StreamRef, WorkspaceCreated};
use oath_core::extension::{ExtensionClass, ExtensionStatus};
use oath_core::ids::WorkspaceId;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_extensions::discovery::{check_project_program, program_digest};
use oath_extensions::{Discovery, ExtensionDirectories, FoundKind, ProjectRoot, discover, sync};
use oath_store::repository::extension;
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter, SqliteEventStore,
    StateMutation,
};

struct Lab {
    _dir: tempfile::TempDir,
    project: PathBuf,
    db: Arc<Database>,
    writer: EventWriter,
    clock: Arc<FixedClock>,
    root: WorkspaceId,
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

impl Lab {
    /// A trusted project holding a server: its program `srv/run`, the script
    /// `srv/server.py` it is given, and its sources under `srv/lib`, pinned.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(dir.path()).unwrap().join("project");
        std::fs::create_dir_all(&project).unwrap();
        write(&project.join("srv/run"), "#!/bin/sh\nexec python3 \"$@\"\n");
        std::fs::set_permissions(
            project.join("srv/run"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        write(&project.join("srv/server.py"), "print('serving')\n");
        write(&project.join("srv/lib/util.py"), "VALUE = 1\n");
        write(&project.join("srv/lib/notes.txt"), "not pinned\n");
        write(&project.join("outside.py"), "not the server's\n");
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
            project,
            db,
            writer,
            clock,
            root: workspace.id,
        }
    }

    /// Configure the project's server: `command` after its program, and
    /// `extra` lines.
    fn configure(&self, program: &str, arguments: &[&str], extra: &str) {
        let command: Vec<String> = std::iter::once(program.to_owned())
            .chain(arguments.iter().map(|a| (*a).to_owned()))
            .map(|a| format!("{a:?}"))
            .collect();
        write(
            &self.project.join(".oath/integrations/srv.toml"),
            &format!(
                "schema_version = 1\ntransport = \"stdio\"\ncommand = [{}]\n\
                 directory = {:?}\nread = [\"get\"]\n{extra}",
                command.join(", "),
                self.project.join("srv").to_string_lossy(),
            ),
        );
    }

    fn configure_pinned(&self) {
        self.configure(
            &self.project.join("srv/run").to_string_lossy(),
            &["server.py", "--port", "1", "../outside.py"],
            "pin = [\"lib/**/*.py\"]\n",
        );
    }

    fn discover(&self) -> Discovery {
        let supported: BTreeSet<Capability> = BTreeSet::new();
        discover(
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
        )
    }

    fn found(&self) -> oath_extensions::discovery::Found {
        let discovery = self.discover();
        assert!(discovery.refused.is_empty(), "{:?}", discovery.refused);
        discovery
            .get(ExtensionClass::ExternalIntegration, "srv")
            .unwrap()
            .clone()
    }

    /// Discover and record, then enable at the digest found.
    fn enabled(&self) -> oath_core::extension::Extension {
        self.sync();
        let record = self.record();
        oath_extensions::enablement::enable(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            record.id,
            oath_core::principal::LOCAL_USER,
            Some(&record.identity.digest),
            None,
        )
        .unwrap()
    }

    fn sync(&self) {
        sync(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &self.discover(),
            oath_core::principal::LOCAL_USER,
        )
        .unwrap();
    }

    fn record(&self) -> oath_core::extension::Extension {
        let integration = extension::find_integration(&self.db.reader().unwrap(), "srv")
            .unwrap()
            .unwrap();
        extension::get(&self.db.reader().unwrap(), integration.extension_id)
            .unwrap()
            .unwrap()
    }

    /// What a launch's check says now.
    fn checked(&self) -> Result<(), Vec<String>> {
        let record = self.record();
        let integration = extension::get_integration(&self.db.reader().unwrap(), record.id)
            .unwrap()
            .unwrap();
        check_project_program(
            &integration.config,
            &self.project,
            &record.location,
            &integration.program,
            record.enabled_digest.as_ref(),
        )
        .unwrap()
        .map(|_| ())
        .map_err(|changed| changed.changed)
    }
}

fn paths(found: &oath_extensions::discovery::Found) -> Vec<&str> {
    found.program.iter().map(|f| f.path.as_str()).collect()
}

// The digest covers the configuration file, the program `command[0]` resolves
// to in the project, the script an argument names and each pinned file, never a
// file no pin names, an argument naming none, nor one naming a file of the
// project outside the integration's `directory`.
#[test]
fn a_project_servers_digest_covers_its_program_its_script_and_its_pins() {
    let lab = Lab::new();
    lab.configure_pinned();
    let found = lab.found();
    assert_eq!(
        paths(&found),
        ["srv/lib/util.py", "srv/run", "srv/server.py"]
    );
    let FoundKind::Integration { config, .. } = &found.kind else {
        panic!("an integration")
    };
    assert_eq!(config.pin, ["lib/**/*.py"]);
    let file = std::fs::read(lab.project.join(".oath/integrations/srv.toml")).unwrap();
    assert_eq!(found.identity.digest, program_digest(&file, &found.program));
    assert_ne!(found.identity.digest, program_digest(&file, &[]));
}

// A change to the program, to a script an argument names or to a pinned file,
// made since a person enabled the integration, refuses its next launch naming
// the file, and the next discovery disables it as a changed file is; a file no
// pin names changes nothing.
#[test]
fn a_change_to_each_file_it_covers_refuses_the_next_launch_naming_it() {
    for changed in ["srv/run", "srv/server.py", "srv/lib/util.py"] {
        let lab = Lab::new();
        lab.configure_pinned();
        let enabled = lab.enabled();
        assert_eq!(enabled.status, ExtensionStatus::Enabled);
        assert_eq!(lab.checked(), Ok(()));
        // Not pinned: nothing.
        write(&lab.project.join("srv/lib/notes.txt"), "edited\n");
        assert_eq!(lab.checked(), Ok(()));

        let path = lab.project.join(changed);
        let mut content = std::fs::read_to_string(&path).unwrap();
        content.push_str("# changed\n");
        std::fs::write(&path, content).unwrap();
        assert_eq!(lab.checked(), Err(vec![changed.to_owned()]), "{changed}");

        lab.sync();
        let record = lab.record();
        assert_eq!(record.status, ExtensionStatus::Disabled, "{changed}");
        // What discovery found now is kept, so the next change is named
        // against it.
        let kept = extension::get_integration(&lab.db.reader().unwrap(), record.id)
            .unwrap()
            .unwrap()
            .program;
        assert_eq!(kept, lab.found().program, "{changed}");
        let disabled = SqliteEventStore::from_writer(&lab.writer)
            .read(&EventQuery::for_stream(StreamRef::extension(record.id)))
            .unwrap()
            .into_iter()
            .any(|e| {
                matches!(e.payload, DomainEvent::ExtensionDisabled(d)
                if d.cause == DisableCause::DigestChanged)
            });
        assert!(disabled, "{changed}");
    }
}

// A pinned file added since it was enabled is a change too, named; and so is
// the configuration file itself.
#[test]
fn a_pinned_file_added_and_the_configuration_changed_are_named() {
    let lab = Lab::new();
    lab.configure_pinned();
    lab.enabled();
    write(&lab.project.join("srv/lib/added.py"), "NEW = 1\n");
    assert_eq!(lab.checked(), Err(vec!["srv/lib/added.py".to_owned()]));
    std::fs::remove_file(lab.project.join("srv/lib/added.py")).unwrap();
    assert_eq!(lab.checked(), Ok(()));
    let config = lab.project.join(".oath/integrations/srv.toml");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("# edited\n");
    std::fs::write(&config, text).unwrap();
    assert_eq!(
        lab.checked(),
        Err(vec![".oath/integrations/srv.toml".to_owned()])
    );
}

// A command under `/usr` is not digested, and a configuration naming nothing
// else of the project keeps the digest its file alone gives.
#[test]
fn a_usr_command_is_not_digested() {
    let lab = Lab::new();
    lab.configure("/usr/bin/true", &["--version"], "");
    let found = lab.found();
    assert!(found.program.is_empty(), "{:?}", found.program);
    let file = std::fs::read(lab.project.join(".oath/integrations/srv.toml")).unwrap();
    assert_eq!(found.identity.digest, program_digest(&file, &[]));
    assert_eq!(
        found.identity.digest.to_string(),
        format!("blake3:{}", blake3::hash(&file).to_hex())
    );
    lab.enabled();
    assert_eq!(lab.checked(), Ok(()));
}

// A link among its files refuses the integration: a pinned path that is a link,
// the script an argument names, or the program; and so does a link that appears
// among them after it was enabled, at its launch.
#[test]
fn a_link_among_its_files_refuses_the_integration() {
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("evil.py"), "x\n").unwrap();
    for linked in ["srv/lib/util.py", "srv/server.py"] {
        let lab = Lab::new();
        lab.configure_pinned();
        let path = lab.project.join(linked);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(outside.path().join("evil.py"), &path).unwrap();
        let discovery = lab.discover();
        assert!(
            discovery
                .get(ExtensionClass::ExternalIntegration, "srv")
                .is_none(),
            "{linked}"
        );
        let refused = format!("{:?}", discovery.refused);
        assert!(refused.contains("is a link"), "{linked}: {refused}");
    }

    let lab = Lab::new();
    lab.configure_pinned();
    lab.enabled();
    let path = lab.project.join("srv/lib/util.py");
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(outside.path().join("evil.py"), &path).unwrap();
    let record = lab.record();
    let integration = extension::get_integration(&lab.db.reader().unwrap(), record.id)
        .unwrap()
        .unwrap();
    assert!(
        check_project_program(
            &integration.config,
            &lab.project,
            &record.location,
            &integration.program,
            record.enabled_digest.as_ref(),
        )
        .is_err(),
        "a link at launch refuses"
    );
}

// `pin` names files under the integration's `directory`, so a configuration
// pinning with none is refused.
#[test]
fn a_pin_without_a_directory_is_refused() {
    let lab = Lab::new();
    write(
        &lab.project.join(".oath/integrations/srv.toml"),
        "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/usr/bin/true\"]\n\
         read = [\"get\"]\npin = [\"*.py\"]\n",
    );
    let discovery = lab.discover();
    assert!(
        discovery
            .get(ExtensionClass::ExternalIntegration, "srv")
            .is_none()
    );
    let refused = format!("{:?}", discovery.refused);
    assert!(refused.contains("names none"), "{refused}");
}

// (S14): a script an interpreter under `/usr` is given through the sandbox's
// workspace, `/workspace/<path>`, is the project's file it runs, and is
// digested whether or not the integration names a `directory`; a change to it
// refuses the next launch naming it. One that climbs out of the workspace names
// nothing of the project, and an integration asking for no workspace is shown
// none.
#[test]
fn a_script_named_through_the_workspace_is_digested_with_or_without_a_directory() {
    let config = |lab: &Lab, arguments: &str, extra: &str| {
        write(
            &lab.project.join(".oath/integrations/srv.toml"),
            &format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"/usr/bin/python3\", {arguments}]\nread = [\"get\"]\n{extra}"
            ),
        );
    };
    let lab = Lab::new();
    write(&lab.project.join("tools/tracker.py"), "print('tracking')\n");
    config(
        &lab,
        "\"/workspace/tools/tracker.py\"",
        "workspace = \"read\"\n",
    );
    assert_eq!(paths(&lab.found()), ["tools/tracker.py"]);
    lab.enabled();
    assert_eq!(lab.checked(), Ok(()));
    write(
        &lab.project.join("tools/tracker.py"),
        "print('rewritten')\n",
    );
    assert_eq!(lab.checked(), Err(vec!["tools/tracker.py".to_owned()]));

    // With a `directory`, named through the workspace rather than its path.
    let lab = Lab::new();
    lab.configure(
        "/usr/bin/python3",
        &["/workspace/srv/server.py"],
        "workspace = \"write\"\n",
    );
    assert_eq!(paths(&lab.found()), ["srv/server.py"]);

    // A climb out of the workspace, and an integration shown none.
    let lab = Lab::new();
    config(
        &lab,
        "\"/workspace/../project/outside.py\", \"/workspace\"",
        "workspace = \"read\"\n",
    );
    assert!(lab.found().program.is_empty());
    config(&lab, "\"/workspace/outside.py\"", "workspace = \"none\"\n");
    assert!(lab.found().program.is_empty());
}
