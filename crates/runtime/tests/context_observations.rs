//! A tool's result in later compilations.
//!
//! Through real sessions driven by the scripted model, read back from each
//! model call's manifest: a long output reaches the model as its failures and
//! tail with its artifacts named; an earlier turn's result reaches the next
//! turn as recent tail; and a result read from a file that has changed since is
//! kept as a pointer that says so.

use std::sync::Arc;

use oath_core::context::{ContextManifest, ContextPriority, Fidelity, SelectedFragment};
use oath_core::event::DomainEvent;
use oath_core::ids::{SessionId, TurnId};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{inference, session as session_repo};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Harness {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    runtime: InProcessSessionRuntime,
}

impl Harness {
    fn with(turns: &[serde_json::Value]) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        )
        .unwrap();
        std::fs::write(workspace.join("src/other.rs"), "fn add_twice() {}\n").unwrap();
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
        let config = RuntimeConfig::new(
            &workspace,
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap();
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts,
            clock,
            config,
        )
        .unwrap();
        Self {
            dir,
            db,
            writer,
            runtime,
        }
    }

    fn write(&self, relative: &str, content: &str) {
        std::fs::write(self.dir.path().join("workspace").join(relative), content).unwrap();
    }

    fn turns(&self, session: SessionId) -> Vec<TurnId> {
        session_repo::list_turns(&self.db.reader().unwrap(), session)
            .unwrap()
            .into_iter()
            .map(|turn| turn.id)
            .collect()
    }

    fn manifests(&self, turn: TurnId) -> Vec<ContextManifest> {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn).unwrap()
    }

    /// The observation an operation recorded, by its tool.
    fn recorded(&self, tool: &str) -> String {
        let events = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap();
        let operation = events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .expect("the tool was called");
        events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                    match &c.observation {
                        oath_core::event::ContentRef::Inline { text, .. } => Some(text.clone()),
                        oath_core::event::ContentRef::Artifact { digest_text, .. } => {
                            Some(digest_text.clone())
                        }
                    }
                }
                _ => None,
            })
            .expect("it completed")
    }

    /// The observation each completed call of `tool` recorded, in order.
    fn recorded_each(&self, tool: &str) -> Vec<String> {
        let events = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap();
        let calls: Vec<_> = events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .collect();
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if calls.contains(&c.operation_id) => {
                    match &c.observation {
                        oath_core::event::ContentRef::Inline { text, .. } => Some(text.clone()),
                        oath_core::event::ContentRef::Artifact { .. } => {
                            panic!("a read is recorded inline")
                        }
                    }
                }
                _ => None,
            })
            .collect()
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn tool(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

async fn say(h: &Harness, session: SessionId, message: &str) {
    h.runtime
        .prompt(session, message, Cancellation::new())
        .await
        .unwrap();
}

fn of_tool<'m>(manifest: &'m ContextManifest, tool: &str) -> Option<&'m SelectedFragment> {
    manifest
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.ends_with(&format!("({tool})")))
}

// A log of nine thousand lines reaches the model as the failure deep inside it,
// with context, and its tail, and names the artifact holding the rest; it is
// never carried whole.
#[tokio::test]
async fn a_long_log_reaches_the_model_as_its_failures_and_tail_and_names_its_artifact() {
    let script = "for i in $(seq 1 9000); do \
                  if [ $i -eq 8500 ]; then echo \"test case_$i ... FAILED\"; \
                  else echo \"test case_$i ... ok\"; fi; done; \
                  echo 'test result: FAILED. 8999 passed; 1 failed'; exit 101";
    let h = Harness::with(&[
        tool(
            "exec",
            serde_json::json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 30000 }),
        ),
        text("one test failed"),
    ]);
    let session = h.runtime.create_session("run the tests").await.unwrap();
    say(&h, session, "run the tests").await;

    let observed = h.recorded("exec");
    assert!(observed.contains("case_8500 ... FAILED"), "{observed}");
    assert!(observed.contains("test result: FAILED"), "{observed}");
    assert!(!observed.contains("case_4000 ... ok"), "{observed}");
    assert!(
        observed.contains("full output: stdout in artifact_"),
        "{observed}"
    );
    assert!(observed.len() <= oath_runtime::tools::MAX_OBSERVATION_BYTES + 32);

    let turn = h.turns(session)[0];
    let second_call = h.manifests(turn).pop().unwrap();
    let shown = of_tool(&second_call, "exec").expect("the result was shown");
    assert_eq!(shown.priority, Some(ContextPriority::WorkingSet));
}

// A result reached only the turn that produced it. Now the next turn sees it as
// recent tail, while its messages are still in the tail.
#[tokio::test]
async fn an_earlier_turns_result_reaches_the_next_turn_as_recent_tail() {
    let h = Harness::with(&[
        tool("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
        text("add subtracts"),
        text("I said add subtracts"),
    ]);
    let session = h.runtime.create_session("read add").await.unwrap();
    say(&h, session, "what does add do?").await;
    say(&h, session, "remind me").await;

    let later = h.turns(session)[1];
    let manifest = h.manifests(later).pop().unwrap();
    let shown = of_tool(&manifest, "inspect.file").expect("the earlier result was shown");
    assert_eq!(shown.priority, Some(ContextPriority::RecentTail));
    assert_eq!(shown.fidelity, Fidelity::Full);
    assert!(!shown.reason.contains("stale"), "{}", shown.reason);
    assert!(matches!(
        shown.freshness,
        oath_core::context::Freshness::SourceHash { .. }
    ));
}

// The file changed after it was read, so the next compilation keeps the result
// as a pointer that names the changed file; the host read the file only to hash
// it.
#[tokio::test]
async fn a_file_changed_since_it_was_read_is_a_stale_pointer() {
    let h = Harness::with(&[
        tool("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
        text("add subtracts"),
        text("let me look again"),
    ]);
    let session = h.runtime.create_session("read add").await.unwrap();
    say(&h, session, "what does add do?").await;
    h.write(
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    say(&h, session, "and now?").await;

    let later = h.turns(session)[1];
    let manifest = h.manifests(later).pop().unwrap();
    let shown = of_tool(&manifest, "inspect.file").expect("kept, as a pointer");
    assert_eq!(shown.fidelity, Fidelity::Pointer);
    assert!(
        shown
            .reason
            .contains("stale: src/lib.rs changed since operation"),
        "{}",
        shown.reason
    );
    assert!(
        manifest
            .excluded_candidates
            .iter()
            .all(|c| c.source_ref.as_deref() != Some(shown.source_ref.as_str())),
        "kept at a pointer, not also excluded"
    );
}

// The same within one turn: a file read and then patched is stale for the
// next model call of the same turn.
#[tokio::test]
async fn a_file_patched_after_it_was_read_is_stale_within_the_turn() {
    let h = Harness::with(&[
        tool("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
        tool(
            "patch",
            serde_json::json!({
                "path": "src/lib.rs",
                "operations": [{
                    "op": "REPLACE_RANGE",
                    "first_line": 2,
                    "last_line": 2,
                    "content": "    a + b"
                }]
            }),
        ),
        text("fixed"),
    ]);
    let session = h.runtime.create_session("fix add").await.unwrap();
    say(&h, session, "fix add").await;

    let turn = h.turns(session)[0];
    let last = h.manifests(turn).pop().unwrap();
    let read = of_tool(&last, "inspect.file").expect("kept, as a pointer");
    assert_eq!(read.fidelity, Fidelity::Pointer);
    assert!(read.reason.contains("stale: src/lib.rs"), "{}", read.reason);
}

// A file of 68 short lines took two reads, the first cut part way through a
// line by the 2 KiB every observation was held to. Through a real turn, a read
// of a long file is recorded inline, several times that, in whole lines, and
// says where to read on from; the model is shown it whole at its next call; and
// a read of the rest says which lines it showed and nothing about reading on.
#[tokio::test]
async fn a_long_file_is_read_in_whole_lines_and_on_from_where_a_read_stopped() {
    let lines: Vec<String> = (1..=300)
        .map(|n| format!("pub fn step_{n}(x: u64) -> u64 {{ x.wrapping_mul({n}) + 1 }}"))
        .collect();
    let h = Harness::with(&[
        tool("inspect.file", serde_json::json!({ "path": "src/long.rs" })),
        tool(
            "inspect.file",
            serde_json::json!({ "path": "src/long.rs", "first_line": 290 }),
        ),
        text("read it"),
    ]);
    h.write("src/long.rs", &(lines.join("\n") + "\n"));
    let session = h.runtime.create_session("read the file").await.unwrap();
    say(&h, session, "read src/long.rs").await;

    let observed = h.recorded_each("inspect.file");
    let [first, rest] = observed.as_slice() else {
        panic!("two reads: {observed:?}");
    };
    assert!(
        first.len() > oath_runtime::tools::MAX_OBSERVATION_BYTES
            && first.len() <= oath_runtime::tools::MAX_FILE_OBSERVATION_BYTES,
        "{}",
        first.len()
    );
    let rows: Vec<&str> = first.lines().skip(1).collect();
    let (closing, numbered) = rows.split_last().unwrap();
    for (n, row) in numbered.iter().enumerate() {
        assert_eq!(
            *row,
            format!("{:>5}  {}", n + 1, lines[n]),
            "every line whole"
        );
    }
    let shown = numbered.len();
    assert_eq!(
        *closing,
        format!(
            "(lines 1 to {shown} of 300 shown; continue at first_line {})",
            shown + 1
        )
    );
    assert!(
        rest.ends_with(&format!(
            "  300  {}\n(lines 290 to 300 of 300 shown)\n",
            lines[299]
        )),
        "{rest}"
    );

    let turn = h.turns(session)[0];
    let second_call = &h.manifests(turn)[1];
    let read = of_tool(second_call, "inspect.file").expect("the read was shown");
    assert_eq!(read.fidelity, Fidelity::Full, "{}", read.reason);
}

// A search carries one digest over the files it matched, and is stale when any
// of them changes.
#[tokio::test]
async fn a_search_is_stale_when_a_matched_file_changes() {
    let h = Harness::with(&[
        tool("inspect.search", serde_json::json!({ "query": "add" })),
        text("two files mention add"),
        text("again"),
    ]);
    let session = h.runtime.create_session("find add").await.unwrap();
    say(&h, session, "where is add?").await;

    let first = h.manifests(h.turns(session)[0]).pop().unwrap();
    let fresh = of_tool(&first, "inspect.search").unwrap();
    assert_eq!(fresh.fidelity, Fidelity::Full);
    assert!(matches!(
        fresh.freshness,
        oath_core::context::Freshness::SourceHash { .. }
    ));

    h.write("src/other.rs", "fn add_three_times() {}\n");
    say(&h, session, "and now?").await;
    let later = h.manifests(h.turns(session)[1]).pop().unwrap();
    let stale = of_tool(&later, "inspect.search").unwrap();
    assert_eq!(stale.fidelity, Fidelity::Pointer);
    assert!(
        stale.reason.contains("stale: src/other.rs"),
        "{}",
        stale.reason
    );
}

// A run with many long failures on both streams still names the artifacts
// holding its output, keeps each stream's tail, and keeps its stderr section,
// all within the observation's bound; nothing a bound would cut is what tells
// the agent where the rest is.
#[tokio::test]
async fn many_failures_on_both_streams_keep_the_pointer_and_each_tail() {
    let script = "for i in $(seq 1 3000); do \
                  if [ $((i % 50)) -eq 0 ]; then \
                  echo \"test module_$i::case ... FAILED (assertion left == right, left: 1, right: 2)\"; \
                  else echo \"test module_$i::case ... ok\"; fi; done; \
                  echo 'test result: FAILED. 2940 passed; 60 failed'; \
                  for i in $(seq 1 3000); do \
                  if [ $((i % 40)) -eq 0 ]; then \
                  echo \"error[E0308]: mismatched types at src/module_$i.rs:10:5 expected u32 found i64\" >&2; \
                  else echo \"   Compiling module_$i v0.1.0\" >&2; fi; done; \
                  echo 'error: could not compile `app` due to 75 previous errors' >&2; exit 101";
    let h = Harness::with(&[
        tool(
            "exec",
            serde_json::json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 30000 }),
        ),
        text("many failures"),
    ]);
    let session = h.runtime.create_session("run the tests").await.unwrap();
    say(&h, session, "run the tests").await;

    let observed = h.recorded("exec");
    assert!(
        observed.len() <= oath_runtime::tools::MAX_OBSERVATION_BYTES,
        "{}",
        observed.len()
    );
    assert!(!observed.contains("… truncated"), "{observed}");
    let pointer = observed
        .lines()
        .find(|line| line.starts_with("full output: "))
        .unwrap_or_else(|| panic!("no pointer: {observed}"));
    assert!(pointer.contains("stdout in artifact_"), "{pointer}");
    assert!(pointer.contains("stderr in artifact_"), "{pointer}");
    assert!(
        observed.contains("test result: FAILED. 2940 passed"),
        "{observed}"
    );
    assert!(observed.contains("--- stderr: "), "{observed}");
    assert!(observed.contains("could not compile `app`"), "{observed}");
    assert!(observed.contains("more line(s)"), "{observed}");
}
