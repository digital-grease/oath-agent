//! A person's install of an executable skill.
//!
//! The data directory is the one the managed runtime is provisioned into for
//! every test, so the first run downloads CPython and later ones find it.
//! These fail rather than skip without `uv` or that first download.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::Capability;
use oath_core::event::{DomainEvent, EventEnvelope, InstallCause};
use oath_core::extension::{ExtensionClass, ExtensionSource};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::ExtensionDirectories;
use oath_extensions::install::{InstallError, InstallHost, Installed, install, package_dir};
use oath_store::repository::extension;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

/// The data directory every test shares, for its provisioned runtime.
fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python")
}

fn supported() -> BTreeSet<Capability> {
    ["filesystem.read"]
        .iter()
        .map(|c| c.parse().unwrap())
        .collect()
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// An executable skill named `name` at `version` in `dir`, depending on
/// nothing, so making its environment needs no download.
fn executable(dir: &Path, name: &str, version: &str) {
    write(
        &dir.join("SKILL.md"),
        &format!("---\nname: {name}\ndescription: Audit a release.\n---\nUse it.\n"),
    );
    write(
        &dir.join("skill.toml"),
        &format!(
            "schema_version = 1\nname = \"{name}\"\nversion = \"{version}\"\npublisher = \"acme\"\n\
             [runtime]\nlanguage = \"python\"\n[[exports]]\nname = \"audit\"\n\
             entrypoint = \"release_audit:audit\"\ndescription = \"Audit a release.\"\n\
             input_schema = \"schemas/in.json\"\noutput_schema = \"schemas/out.json\"\n\
             capability_ceiling = [\"filesystem.read\"]\n"
        ),
    );
    write(
        &dir.join("requirements.txt"),
        "# nothing beyond the standard library\n",
    );
    write(
        &dir.join("release_audit.py"),
        "def audit(x):\n    return x\n",
    );
    write(&dir.join("schemas/in.json"), "{\"type\": \"object\"}");
    write(&dir.join("schemas/out.json"), "{\"type\": \"object\"}");
}

struct Lab {
    _dir: tempfile::TempDir,
    root: PathBuf,
    db: Arc<Database>,
    writer: EventWriter,
    clock: Arc<FixedClock>,
    directories: ExtensionDirectories,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let user = root.join("config");
        std::fs::create_dir_all(user.join("skills")).unwrap();
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 64);
        Self {
            _dir: dir,
            directories: ExtensionDirectories {
                system: None,
                user: Some(user),
                project: false,
            },
            root,
            db,
            writer,
            clock,
        }
    }

    fn install(&self, path: &Path) -> Result<Installed, InstallError> {
        let supported = supported();
        let data = data_dir();
        install(
            InstallHost {
                db: &self.db,
                writer: &self.writer,
                clock: self.clock.as_ref(),
                data_dir: &data,
                directories: &self.directories,
                project: None,
                supported: &supported,
            },
            path,
            LOCAL_USER,
        )
    }

    fn installs(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
            .unwrap()
            .into_iter()
            .filter(|e| {
                matches!(&e.payload, DomainEvent::ExtensionInstalled(i)
                    if i.cause == InstallCause::Installed)
            })
            .collect()
    }
}

// An install copies what was digested, read-only, makes its environment, and
// records what runs as the extension's installed identity, attributed to the
// person; installing it again records nothing.
#[test]
fn an_install_runs_a_copy_of_what_was_digested_and_is_recorded_once() {
    let lab = Lab::new();
    let skill = lab.root.join("config/skills/release-audit");
    executable(&skill, "release-audit", "1.3.0");

    let installed = lab.install(&skill).unwrap();
    assert!(installed.newly);
    let record = &installed.extension;
    assert_eq!(record.source, ExtensionSource::User);
    assert_eq!(record.identity.class, ExtensionClass::ExecutableSkill);
    assert_eq!(record.installed_identity.as_ref(), Some(&record.identity));
    assert_eq!(
        installed.package_dir,
        package_dir(&data_dir(), &record.identity.digest)
    );
    let copied = installed.package_dir.join("release_audit.py");
    assert_eq!(
        std::fs::read_to_string(&copied).unwrap(),
        "def audit(x):\n    return x\n"
    );
    let mode = std::fs::metadata(&copied).unwrap().permissions().mode();
    assert_eq!(mode & 0o222, 0, "read-only: {mode:o}");
    assert!(
        installed
            .environment
            .unwrap()
            .dir
            .join("COMPLETE")
            .is_file()
    );

    let events = lab.installs();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].principal_id, Some(LOCAL_USER));

    let again = lab.install(&skill).unwrap();
    assert!(!again.newly);
    assert_eq!(lab.installs().len(), 1, "nothing more recorded");
}

// The installed and active versions are distinct. A skill found at a new
// version runs the one installed until a person installs the new one.
#[test]
fn a_new_version_found_runs_the_installed_one_until_it_is_installed() {
    let lab = Lab::new();
    let skill = lab.root.join("config/skills/release-audit");
    executable(&skill, "release-audit", "1.3.0");
    let first = lab.install(&skill).unwrap();

    executable(&skill, "release-audit", "1.4.0");
    let discovery = oath_extensions::discover(&lab.directories, None, &supported());
    oath_extensions::sync(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &discovery,
        LOCAL_USER,
    )
    .unwrap();
    let found = extension::get(&lab.db.reader().unwrap(), first.extension.id)
        .unwrap()
        .unwrap();
    assert_eq!(found.identity.version, "1.4.0", "what was found");
    assert_eq!(
        found
            .installed_identity
            .as_ref()
            .map(|i| i.version.as_str()),
        Some("1.3.0"),
        "what runs"
    );

    let second = lab.install(&skill).unwrap();
    assert!(second.newly);
    assert_eq!(
        second
            .extension
            .installed_identity
            .as_ref()
            .map(|i| i.version.as_str()),
        Some("1.4.0")
    );
    assert_ne!(
        second.package_dir, first.package_dir,
        "each version its own copy"
    );
    assert!(first.package_dir.is_dir(), "the old copy is left as it was");
}

// A path outside the directories the host reads installs as the person's own.
#[test]
fn a_skill_from_anywhere_else_installs_as_the_persons_own() {
    let lab = Lab::new();
    let skill = lab.root.join("elsewhere/release-audit");
    executable(&skill, "release-audit", "1.3.0");
    let installed = lab.install(&skill).unwrap();
    assert_eq!(installed.extension.source, ExtensionSource::User);
    assert_eq!(
        installed.extension.location,
        skill.to_string_lossy().into_owned()
    );
}

// Install refuses what it cannot run or should not take: a declarative skill, a
// name another source has, and a skill in a project the host was not shown as
// trusted.
#[test]
fn install_refuses_what_it_should_not_take() {
    let lab = Lab::new();
    let declarative = lab.root.join("config/skills/notes");
    write(
        &declarative.join("SKILL.md"),
        "---\nname: notes\ndescription: Notes.\n---\nWrite notes.\n",
    );
    assert!(matches!(
        lab.install(&declarative),
        Err(InstallError::Declarative(_))
    ));

    executable(
        &lab.root.join("config/skills/release-audit"),
        "release-audit",
        "1.3.0",
    );
    let twin = lab.root.join("elsewhere/release-audit");
    executable(&twin, "release-audit", "2.0.0");
    assert!(matches!(
        lab.install(&twin),
        Err(InstallError::NameTaken(_))
    ));

    let project = lab.root.join("repo/.oath/skills/release-check");
    executable(&project, "release-check", "1.0.0");
    assert!(matches!(
        lab.install(&project),
        Err(InstallError::UntrustedProject)
    ));
    assert!(lab.installs().is_empty(), "nothing was recorded");
}
