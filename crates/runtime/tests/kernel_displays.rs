//! What a Python execution displays, kept and said, in a real kernel in a
//! real sandbox driven by the scripted model.
//!
//! Each display is recorded as `kernel.display.produced` on the session's
//! stream as it arrives, caused by its execution's `operation.started`, each
//! representation a `DISPLAY` artifact of `STANDARD` retention the event
//! declares; the execution's observation gains a line per display, and
//! names what was dropped; and a deletion of the session removes the
//! display artifacts with everything else it held.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::artifact::ArtifactKind;
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope, KernelDisplayProduced, StreamRef};
use oath_core::ids::{PrincipalId, SeededIds, SessionId};
use oath_core::kernel::DisplayMediaType;
use oath_core::sensitivity::RetentionClass;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{
    ArtifactCatalog, ArtifactStore, LocalCasArtifactStore, SqliteArtifactCatalog,
};
use oath_store::repository::session;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

const SEED: u64 = 0x18_06;

/// A one-pixel PNG, base64.
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

/// Where the managed runtime lives for every test in the workspace.
fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap()
            .with_ids(Arc::new(SeededIds::new(SEED + 1))),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    /// A host that runs Python, driven by `turns`.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            RuntimeConfig::new(
                self.dir.path().join("workspace"),
                ModelSource::Scripted {
                    script: serde_json::json!({ "turns": turns }).to_string(),
                },
            )
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_state_dir(self.dir.path().join("state"))
            .with_python(python_data()),
        )
        .unwrap()
    }

    fn person(&self, session_id: SessionId) -> PrincipalId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .principal_id
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    /// Each display recorded in `session_id`, with its envelope.
    fn displays(&self, session_id: SessionId) -> Vec<(EventEnvelope, KernelDisplayProduced)> {
        self.events(session_id)
            .into_iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::KernelDisplayProduced(display) => {
                    let display = display.clone();
                    Some((e, display))
                }
                _ => None,
            })
            .collect()
    }

    /// The observation of the last `python.execute` that completed.
    fn last_execution(&self, session_id: SessionId) -> String {
        self.events(session_id)
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                DomainEvent::OperationCompleted(completed) => match completed.observation {
                    ContentRef::Inline { text, .. } => {
                        text.starts_with("kernel kernel_").then_some(text)
                    }
                    _ => None,
                },
                _ => None,
            })
            .expect("an execution completed")
    }

    fn catalog(&self) -> SqliteArtifactCatalog {
        SqliteArtifactCatalog::new(Arc::clone(&self.db))
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn python(code: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": serde_json::json!({ "code": code }).to_string() }]
    })
}

/// Code that displays a PNG and ends in a value whose HTML is a display.
fn image_and_table() -> String {
    format!(
        "import base64\n\
         from IPython.display import Image, display\n\
         display(Image(data=base64.b64decode('{PNG}')))\n\
         class Table:\n\
         \x20   def _repr_html_(self):\n\
         \x20       return '<table><tr><td>1</td></tr></table>'\n\
         \x20   def __repr__(self):\n\
         \x20       return 'Table(1)'\n\
         Table()"
    )
}

/// A session whose one execution ran `code`, on a host since stopped.
async fn ran(lab: &Lab, code: &str) -> SessionId {
    let host = lab.host(&[python(code), text("shown")]);
    let session_id = host.create_session("display").await.unwrap();
    host.prompt(session_id, "show it", Cancellation::new())
        .await
        .unwrap();
    host.shutdown().await;
    session_id
}

// Each display is `kernel.display.produced` on the session's stream, caused by
// its execution's `operation.started`, naming the execution and its index; each
// representation is a `DISPLAY` artifact of `STANDARD` retention holding
// exactly what was displayed, which the event declares, so the history retains
// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_display_is_recorded_caused_by_its_execution_with_its_artifacts() {
    let lab = Lab::new();
    let session_id = ran(&lab, &image_and_table()).await;
    let displays = lab.displays(session_id);
    assert_eq!(displays.len(), 2, "the image and the table's HTML");
    let events = lab.events(session_id);
    for (index, (envelope, display)) in displays.iter().enumerate() {
        assert_eq!(display.index, index as u32);
        assert_eq!(envelope.session_id, Some(session_id));
        assert_eq!(envelope.stream, StreamRef::session(session_id));
        let started = events
            .iter()
            .find(|e| {
                matches!(&e.payload, DomainEvent::OperationStarted(s)
                    if s.operation_id == display.operation_id)
            })
            .expect("the execution started");
        assert_eq!(envelope.causation_id, Some(started.id));
        let declared: Vec<_> = envelope
            .artifact_refs
            .iter()
            .map(|r| r.artifact_id)
            .collect();
        for representation in &display.representations {
            assert!(declared.contains(&representation.artifact_id));
            let artifact = lab
                .catalog()
                .get(representation.artifact_id)
                .unwrap()
                .expect("stored");
            assert_eq!(artifact.kind, ArtifactKind::Display);
            assert_eq!(artifact.retention_class, RetentionClass::Standard);
            assert_eq!(artifact.mime_type, representation.media_type.as_str());
            assert_eq!(artifact.size, representation.size);
        }
    }
    let image = displays[0]
        .1
        .representations
        .iter()
        .find(|r| r.media_type == DisplayMediaType::ImagePng)
        .expect("the image");
    let png = lab.artifacts.get(image.artifact_id).unwrap();
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "the PNG as displayed");
    assert_eq!(png.len(), 70);
    let html = displays[1]
        .1
        .representations
        .iter()
        .find(|r| r.media_type == DisplayMediaType::TextHtml)
        .expect("the table's HTML");
    assert_eq!(
        lab.artifacts.get(html.artifact_id).unwrap(),
        b"<table><tr><td>1</td></tr></table>"
    );
    assert_eq!(displays[1].1.text.as_deref(), Some("Table(1)"));
}

// The execution's observation gains a line per display, its media types, sizes
// and artifacts and its text form, inside the observation's bound; the value's
// text form is still the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_model_reads_a_line_per_display_inside_the_observation_s_bound() {
    let lab = Lab::new();
    let session_id = ran(&lab, &image_and_table()).await;
    let said = lab.last_execution(session_id);
    // Inside the bound, and nothing cut by it: the namespace's catalog,
    // which comes last, is said (the room the lines take is held by `turn`'s
    // own tests, with much said before them).
    assert!(
        said.len() <= 2 * 1024 && !said.ends_with('…'),
        "{}",
        said.len()
    );
    assert!(said.contains("--- namespace: "), "{said}");
    assert!(said.contains("result: Table(1)"), "{said}");
    let displays = lab.displays(session_id);
    for (_, display) in &displays {
        let line = said
            .lines()
            .find(|line| line.starts_with(&format!("display {}:", display.index)))
            .unwrap_or_else(|| panic!("a line for display {}: {said}", display.index));
        for representation in &display.representations {
            assert!(
                line.contains(&format!(
                    "{} ({} bytes, {})",
                    representation.media_type.as_str(),
                    representation.size,
                    representation.artifact_id
                )),
                "{line}"
            );
        }
    }
    assert!(said.contains("; text: \"Table(1)\""), "{said}");
}

// A media type a display does not keep, and displays past the count, are
// dropped and named in what the model reads, and nothing is recorded of what
// was dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_execution_s_displays_leave_out_is_named_to_the_model() {
    let lab = Lab::new();
    let session_id = ran(
        &lab,
        "display({'application/javascript': 'alert(1)', 'text/plain': 'js'}, raw=True)\n\
         for i in range(19):\n    display(i)",
    )
    .await;
    assert_eq!(lab.displays(session_id).len(), 16);
    let said = lab.last_execution(session_id);
    let listing = said
        .lines()
        .find_map(|line| {
            line.split_once("every one listed in ")
                .map(|(_, id)| id.to_owned())
        })
        .expect("sixteen displays do not all fit, so they are listed");
    let listing: oath_core::ids::ArtifactId = listing.parse().unwrap();
    let every = String::from_utf8(lab.artifacts.get(listing).unwrap()).unwrap();
    assert!(
        every.contains(
            "display 0 left out application/javascript (a media type a display does not keep)"
        ),
        "{every}"
    );
    assert!(
        every.contains("4 more display(s) dropped: an execution keeps at most 16"),
        "{every}"
    );
    assert!(lab.displays(session_id).iter().all(|(_, d)| {
        d.representations
            .iter()
            .all(|r| r.media_type == DisplayMediaType::TextPlain)
    }));
}

// A deletion of the session removes its displays' artifacts with everything
// else it held, since only its history referenced them (deletion walk).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_session_removes_its_display_artifacts() {
    let lab = Lab::new();
    let session_id = ran(&lab, &image_and_table()).await;
    let artifacts: Vec<_> = lab
        .displays(session_id)
        .iter()
        .flat_map(|(_, d)| {
            d.representations
                .iter()
                .map(|r| r.artifact_id)
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(artifacts.len(), 4);
    let host = lab.host(&[]);
    let deleted = host
        .delete(
            lab.person(session_id),
            session_id,
            true,
            Cancellation::new(),
        )
        .await
        .expect("the session is deleted");
    assert!(deleted.deleted);
    host.shutdown().await;
    for artifact in artifacts {
        assert!(
            lab.catalog().get(artifact).unwrap().is_none(),
            "{artifact} outlived its session"
        );
        assert!(lab.artifacts.get(artifact).is_err());
    }
}
