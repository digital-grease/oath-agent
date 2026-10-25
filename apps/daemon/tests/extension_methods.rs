//! `extension.list`, `extension.enable` and `extension.disable`, as the
//! daemon answers them.
//!
//! The answering function is the one the socket and the in-process CLI both
//! use: a listing never shows a host path, shows a project's local server's
//! resolved command before a person enables it, and an enable or disable is
//! a person's act, refused without an identified principal.

use std::path::Path;
use std::sync::Arc;

use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_protocol::command::{
    ExtensionDisableParams, ExtensionEnableParams, ExtensionListParams, Request, Response,
};
use oath_protocol::dto::{ExtensionKind, ExtensionOrigin, ExtensionState, IntegrationLink};
use oath_runtime::extensions::{ExtensionDirectories, ExtensionHost, ProjectRoot};
use oath_store::{Database, DatabaseConfig, EventWriter};

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

struct Lab {
    _dir: tempfile::TempDir,
    project: std::path::PathBuf,
    host: ExtensionHost,
}

impl Lab {
    /// A trusted project with a local server whose command lies within it,
    /// and a person's own declarative skill.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let project = root.join("repo");
        write(&project.join("tools/server/run"), "#!/bin/sh\n");
        write(
            &project.join(".oath/integrations/tracker.toml"),
            &format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"{}\", \"--quiet\", \"{}\", \"{}\"]\n\
                 directory = \"{}\"\n",
                project.join("tools/server/run").display(),
                project.join("tools/server/run").display(),
                root.join("secrets/token").display(),
                project.join("tools/server").display()
            ),
        );
        write(
            &root.join("config/skills/notes/SKILL.md"),
            "---\nname: notes\ndescription: Notes.\n---\nWrite notes.\n",
        );
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let workspace =
            oath_execution::isolation::open_root(&db, &writer, clock.as_ref(), &project, None)
                .unwrap()
                .id;
        let (host, notices) = ExtensionHost::load(
            db,
            writer,
            clock,
            ExtensionDirectories {
                system: None,
                user: Some(root.join("config")),
                project: true,
            },
            Some(&ProjectRoot {
                workspace_id: workspace,
                host_path: project.clone(),
                trusted: true,
            }),
        )
        .unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        Self {
            _dir: dir,
            project,
            host,
        }
    }

    fn list(&self) -> Vec<oath_protocol::command::ExtensionEntry> {
        match oath_daemon::answer_extension_request(
            &self.host,
            None,
            Request::ExtensionList(ExtensionListParams {}),
        )
        .unwrap()
        {
            Response::ExtensionList(listed) => listed.extensions,
            other => panic!("{other:?}"),
        }
    }
}

// A listing is a read, shows each extension by its path within its project or
// its configured name and never a host path, and shows a project's local
// server's resolved command, within the project, before anyone enables it.
#[test]
fn a_listing_shows_no_host_path_and_a_servers_command_before_its_enable() {
    let lab = Lab::new();
    let listed = lab.list();
    assert_eq!(listed.len(), 2, "{listed:?}");
    let text = serde_json::to_string(&listed).unwrap();
    assert!(
        !text.contains(&*lab.project.to_string_lossy()),
        "no host path on the wire: {text}"
    );
    let tracker = listed
        .iter()
        .find(|e| e.class == ExtensionKind::ExternalIntegration)
        .unwrap();
    assert_eq!(tracker.source, ExtensionOrigin::Project);
    assert_eq!(tracker.status, ExtensionState::Available);
    assert!(!tracker.takes_part, "a project's server waits for a person");
    assert_eq!(tracker.shown_as, ".oath/integrations/tracker.toml");
    assert_eq!(tracker.transport, Some(IntegrationLink::Stdio));
    let launch = tracker.launch.as_ref().expect("its launch is shown");
    assert_eq!(launch.directory.as_deref(), Some("tools/server"));
    assert_eq!(
        launch.command,
        [
            "tools/server/run",
            "--quiet",
            "tools/server/run",
            oath_runtime::extensions::HIDDEN_PATH
        ],
        "an argument outside the project is not shown"
    );

    // A program removed since discovery no longer resolves within the project,
    // and its configured host path is still not shown.
    std::fs::remove_file(lab.project.join("tools/server/run")).unwrap();
    let listed = lab.list();
    let text = serde_json::to_string(&listed).unwrap();
    assert!(
        !text.contains(&*lab.project.to_string_lossy()),
        "no host path on the wire: {text}"
    );
    let launch = listed
        .iter()
        .find(|e| e.class == ExtensionKind::ExternalIntegration)
        .and_then(|e| e.launch.clone())
        .unwrap();
    assert_eq!(launch.command[0], oath_runtime::extensions::HIDDEN_PATH);
    let notes = listed
        .iter()
        .find(|e| e.class == ExtensionKind::DeclarativeSkill)
        .unwrap();
    assert_eq!(
        (notes.source, notes.shown_as.as_str()),
        (ExtensionOrigin::User, "skills/notes")
    );
    assert!(notes.takes_part);
}

// Enabling and disabling are a person's acts: refused with no identified
// principal, and recorded with the one identified.
#[test]
fn an_enable_or_disable_is_a_persons_act() {
    let lab = Lab::new();
    let tracker = lab
        .list()
        .into_iter()
        .find(|e| e.class == ExtensionKind::ExternalIntegration)
        .unwrap();
    let enable = || {
        Request::ExtensionEnable(ExtensionEnableParams {
            extension_id: tracker.extension_id,
            digest: Some(tracker.digest.clone()),
            visibility: None,
        })
    };
    assert!(
        oath_daemon::answer_extension_request(&lab.host, None, enable()).is_err(),
        "no peer identity, no act"
    );
    match oath_daemon::answer_extension_request(&lab.host, Some(LOCAL_USER), enable()).unwrap() {
        Response::ExtensionEnable(done) => {
            assert_eq!(done.extension.status, ExtensionState::Enabled);
            assert!(done.extension.takes_part);
            assert_eq!(done.lock_failure, None);
        }
        other => panic!("{other:?}"),
    }
    let lock = std::fs::read_to_string(lab.project.join(".oath/extensions.lock")).unwrap();
    assert!(lock.contains(".oath/integrations/tracker.toml"), "{lock}");

    let disable = Request::ExtensionDisable(ExtensionDisableParams {
        extension_id: tracker.extension_id,
    });
    match oath_daemon::answer_extension_request(&lab.host, Some(LOCAL_USER), disable).unwrap() {
        Response::ExtensionDisable(done) => {
            assert_eq!(done.extension.status, ExtensionState::Disabled);
            assert!(!done.extension.takes_part);
        }
        other => panic!("{other:?}"),
    }
}
