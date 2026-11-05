//! The floor of free space on the disk holding the store: below it a new turn
//! is refused before anything of it is recorded, and a running one ends
//! `FAILED` at its next iteration, saying the disk is nearly full.
//!
//! No test fills a disk: the free space is a stand-in's, which answers
//! enough for as many reads as a case allows and then too little, so the
//! iteration a turn meets the floor at is the case's to choose.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use oath_core::event::{EventType, GlobalSeq};
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::disk::{DiskFloor, FreeSpace};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

/// Free space enough for the first `enough` reads, and then one byte
/// below the floor; or a free space that cannot be read.
#[derive(Debug)]
struct Disk {
    enough: usize,
    unreadable: bool,
    reads: AtomicUsize,
}

impl FreeSpace for Disk {
    fn available(&self, _dir: &Path) -> std::io::Result<u64> {
        if self.unreadable {
            return Err(std::io::Error::other("statvfs failed"));
        }
        let read = self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(if read < self.enough { FLOOR } else { FLOOR - 1 })
    }
}

const FLOOR: u64 = oath_store::paths::DISK_FLOOR_BYTES;

struct Lab {
    _dir: crate::scratch::Scratch,
    writer: Arc<EventWriter>,
    runtime: InProcessSessionRuntime,
    disk: Arc<Disk>,
}

impl Lab {
    fn new(script: &str, disk: Disk) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "pub fn add() {}\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let disk = Arc::new(disk);
        let config = RuntimeConfig::new(
            &workspace,
            ModelSource::Scripted {
                script: script.to_owned(),
            },
        )
        .granting(tool_capabilities())
        .unwrap()
        .with_disk_floor(DiskFloor {
            bytes: FLOOR,
            free: Arc::clone(&disk) as Arc<dyn FreeSpace>,
        });
        let runtime =
            InProcessSessionRuntime::new(db, Arc::clone(&writer), artifacts, clock, config)
                .unwrap();
        Self {
            _dir: dir,
            writer,
            runtime,
            disk,
        }
    }

    fn turns_started(&self) -> usize {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
            .iter()
            .filter(|e| e.event_type == EventType::new("turn.started").unwrap())
            .count()
    }
}

fn disk(enough: usize) -> Disk {
    Disk {
        enough,
        unreadable: false,
        reads: AtomicUsize::new(0),
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

const SCRIPT: &str = r#"{"turns": [
  {"kind": "RESPOND", "finish_reason": "TOOL_CALL",
   "items": [{"kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
              "arguments": "{\"path\": \"src/lib.rs\"}"}]},
  {"kind": "RESPOND", "finish_reason": "STOP",
   "items": [{"kind": "ASSISTANT_TEXT", "text": "read it"}]}
]}"#;

// Below the floor a new turn is refused, saying the disk holding the store is
// nearly full, and nothing of it is recorded; the floor itself is enough.
#[test]
fn a_new_turn_below_the_floor_is_refused_and_nothing_of_it_is_recorded() {
    let lab = Lab::new(SCRIPT, disk(0));
    let session = block_on(lab.runtime.create_session("read a file")).unwrap();
    let refused = block_on(lab.runtime.prompt(session, "read it", Cancellation::new()));
    match refused {
        Err(RuntimeError::Refused(why)) => {
            assert!(why.contains("nearly full"), "{why}");
            assert!(why.contains(&(FLOOR - 1).to_string()), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(lab.turns_started(), 0, "no turn was started");

    let lab = Lab::new(SCRIPT, disk(usize::MAX));
    let session = block_on(lab.runtime.create_session("read a file")).unwrap();
    let ran = block_on(lab.runtime.prompt(session, "read it", Cancellation::new())).unwrap();
    assert_eq!(
        ran.outcome,
        LoopOutcome::TurnComplete,
        "at the floor, work goes on"
    );
}

// A turn that started with room ends `FAILED` at its next iteration once the
// disk is below the floor, its first call's work done and recorded, and the
// reason said.
#[test]
fn a_running_turn_ends_failed_at_its_next_iteration_below_the_floor() {
    // One read before the turn starts and one at its first iteration.
    let lab = Lab::new(SCRIPT, disk(2));
    let session = block_on(lab.runtime.create_session("read a file")).unwrap();
    let outcome = block_on(lab.runtime.prompt(session, "read it", Cancellation::new())).unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert_eq!(outcome.status, TurnStatus::Failed);
    assert_eq!(outcome.tool_calls, 1, "the first iteration's call ran");
    assert_eq!(outcome.model_calls, 1, "and no second model call");
    assert!(
        outcome
            .failure
            .as_deref()
            .is_some_and(|f| f.contains("nearly full")),
        "{:?}",
        outcome.failure
    );
    assert_eq!(lab.disk.reads.load(Ordering::SeqCst), 3);
}

// A free space that cannot be read stops work the same way, failing closed.
#[test]
fn a_free_space_that_cannot_be_read_refuses_a_new_turn() {
    let lab = Lab::new(
        SCRIPT,
        Disk {
            enough: 0,
            unreadable: true,
            reads: AtomicUsize::new(0),
        },
    );
    let session = block_on(lab.runtime.create_session("read a file")).unwrap();
    match block_on(lab.runtime.prompt(session, "read it", Cancellation::new())) {
        Err(RuntimeError::Refused(why)) => assert!(why.contains("cannot be read"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(lab.turns_started(), 0);
}

// (provisional): the host's floor is 1 GiB, read by `statvfs` from the machine,
// which a fresh temporary directory passes.
#[test]
fn the_hosts_floor_is_a_gibibyte_of_the_machines_own_free_space() {
    let floor = DiskFloor::host();
    assert_eq!(floor.bytes, 1 << 30);
    let dir = crate::scratch::tempdir().unwrap();
    assert!(floor.free.available(dir.path()).unwrap() > 0);
    assert_eq!(
        RuntimeConfig::new(
            dir.path(),
            ModelSource::Scripted {
                script: SCRIPT.into()
            }
        )
        .disk_floor
        .bytes,
        1 << 30
    );
}
