//! Agent programs as the host finds them: read from the person's configuration
//! and never a project's, and taking part only as a person enabled them.

use std::collections::BTreeSet;
use std::sync::Arc;

use oath_core::event::{DisableCause, DomainEvent};
use oath_core::extension::{Extension, ExtensionStatus};
use oath_core::ids::ExtensionId;
use oath_core::principal::LOCAL_USER;
use oath_core::program_agent::{ProgramAgent, ProgramKind};
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::discovery::ProjectRoot;
use oath_extensions::enablement::{self, EnablementError};
use oath_extensions::{Discovery, ExtensionDirectories, FoundKind, discover, sync};
use oath_store::repository::extension;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter};

const WORKER: &str = "schema_version = 1\nprotocol = \"program\"\nprogram = \"antigravity\"\n";

struct Lab {
    dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: EventWriter,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 64);
        Self {
            dir,
            db,
            writer,
            clock,
        }
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.dir.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn found(&self, project: Option<&ProjectRoot>) -> Discovery {
        let user = self.dir.path().join("config");
        std::fs::create_dir_all(&user).unwrap();
        let found = discover(
            &ExtensionDirectories {
                system: None,
                user: Some(user),
                project: true,
            },
            project,
            &BTreeSet::new(),
        );
        sync(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &found,
            LOCAL_USER,
        )
        .unwrap();
        found
    }

    fn worker(&self) -> (Extension, ProgramAgent) {
        let reader = self.db.reader().unwrap();
        let agent = extension::find_program_agent(&reader, "worker")
            .unwrap()
            .unwrap();
        let record = extension::get(&reader, agent.extension_id)
            .unwrap()
            .unwrap();
        (record, agent)
    }

    fn enable(&self, id: ExtensionId, record: &Extension) -> Result<Extension, EnablementError> {
        enablement::enable(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            id,
            LOCAL_USER,
            Some(&record.identity.digest),
            None,
        )
    }
}

// A project never names an agent program: what one is given is the person's
// work and what it is signed in by is theirs.
#[test]
fn an_agent_program_is_the_persons_to_configure_and_never_a_projects() {
    let lab = Lab::new();
    lab.write(
        "project/.oath/integrations/worker.toml",
        &format!("{WORKER}commands = true\n"),
    );
    let root = ProjectRoot {
        workspace_id: oath_core::ids::WorkspaceId::generate(),
        host_path: std::fs::canonicalize(lab.dir.path().join("project")).unwrap(),
        trusted: true,
    };
    let found = lab.found(Some(&root));
    assert!(found.found.is_empty(), "{:?}", found.found);
    assert!(
        found.refused[0]
            .refusal
            .to_string()
            .contains("does not name an agent program"),
        "{:?}",
        found.refused
    );
}

// It takes part only once a person enables it, at the digest of what they were
// shown; and a configuration that changes, by one word, turns it off until they
// enable it again, since what they agreed to is not what it says now.
#[test]
fn an_agent_program_takes_part_only_as_a_person_enabled_it() {
    let lab = Lab::new();
    lab.write(
        "config/integrations/worker.toml",
        &format!("{WORKER}commands = false\n"),
    );
    let found = lab.found(None);
    assert!(matches!(
        &found.found[0].kind,
        FoundKind::ProgramAgent { name, config }
            if name == "worker" && config.program == ProgramKind::Antigravity
    ));
    let (record, agent) = lab.worker();
    assert_eq!(record.status, ExtensionStatus::Available);
    assert!(!agent.takes_part(&record), "found, and never enabled");

    let enabled = lab.enable(record.id, &record).unwrap();
    assert!(agent.takes_part(&enabled));

    // Commands on, where the person had agreed to none.
    lab.write(
        "config/integrations/worker.toml",
        &format!("{WORKER}commands = true\n"),
    );
    assert!(matches!(
        lab.enable(record.id, &{
            let mut stale = record.clone();
            stale.identity.digest = oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![7; 32],
            )
            .unwrap();
            stale
        }),
        Err(EnablementError::Changed { .. })
    ));
    lab.found(None);
    let (changed, now) = lab.worker();
    assert_eq!(changed.id, record.id, "the same one");
    assert!(now.config.commands);
    assert_eq!(changed.status, ExtensionStatus::Disabled);
    assert!(!now.takes_part(&changed));
    let events = oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::for_stream(
            oath_core::event::StreamRef::extension(record.id),
        ))
        .unwrap();
    assert!(matches!(
        &events.last().unwrap().payload,
        DomainEvent::ExtensionDisabled(d) if d.cause == DisableCause::DigestChanged
    ));
    let again = lab.enable(changed.id, &changed).unwrap();
    assert!(now.takes_part(&again));
}
