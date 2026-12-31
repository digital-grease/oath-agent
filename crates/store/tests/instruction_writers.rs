//! What could have written a folder's instruction file, as far as a root
//! agent's `patch` goes.
//!
//! A patch's dispatch mark names the file each of its writes reaches
//! through the folder's links, its target, so a patch counts as a file's
//! writer only when a target is that file, in its own folder or translated
//! into one that overlaps it; a mark written before marks named their targets
//! names none and counts for every file; and a patch started and not yet marked
//! counts until its mark, while one that ended unmarked wrote nothing. Each ledger here is written by hand, so each
//! shape the rule reads is exactly the one under test.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::event::{
    ContentRef, DispatchedFile, DomainEvent, NewEvent, OperationCancelled, OperationCompleted,
    OperationDispatched, OperationFailed, OperationStarted, StreamRef, ToolCallRequested,
    WorkspaceCreated,
};
use oath_core::ids::{OperationId, WorkspaceId};
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::workspace::{
    InstructionWriter, Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus,
};
use oath_store::StateMutation;
use oath_store::repository::instruction;

/// A ledger with one session whose root agent patches in its folders.
struct Ledger {
    h: Harness,
    b: Bootstrap,
}

impl Ledger {
    fn new() -> Self {
        let h = Harness::new();
        let b = h.bootstrap();
        h.writer
            .commit(
                h.user_message(b.session_id, "work"),
                vec![StateMutation::SetSessionRootAgent {
                    session_id: b.session_id,
                    root_agent_id: b.agent_id,
                    expected_version: 1,
                }],
            )
            .unwrap();
        Self { h, b }
    }

    /// A folder the host recorded at `host_path`, a root workspace.
    fn folder(&self, host_path: &str) -> WorkspaceId {
        let workspace = Workspace {
            id: self.h.world.next_id(),
            backend: WorkspaceBackendKind::HostDirectory,
            host_path: Some(host_path.to_owned()),
            base_ref: None,
            base_manifest_artifact_id: None,
            parent_workspace_id: None,
            mode: WorkspaceMode::LiveRw,
            owner_agent_id: None,
            status: WorkspaceStatus::Ready,
            created_at: self.h.now(),
            ended_at: None,
        };
        self.commit(
            StreamRef::workspace(workspace.id),
            DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
            vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
        );
        workspace.id
    }

    fn commit(&self, stream: StreamRef, payload: DomainEvent, mutations: Vec<StateMutation>) {
        self.h
            .writer
            .commit(
                NewEvent::builder(stream, self.h.now(), payload)
                    .id(self.h.world.next_id())
                    .build(),
                mutations,
            )
            .unwrap();
    }

    /// The root agent's `patch` in `folder`, asked for and started, not
    /// yet marked.
    fn started(&self, folder: WorkspaceId) -> OperationId {
        let operation = Operation {
            id: self.h.world.next_id(),
            kind: "patch".into(),
            principal_id: self.b.principal_id,
            agent_id: Some(self.b.agent_id),
            task_id: Some(self.b.task_id),
            status: OperationStatus::Requested,
            idempotency_key: None,
            recovery_strategy: RecoveryStrategy::JournalReconcile,
            input_ref: None,
            output_ref: None,
            requested_at: self.h.now(),
            started_at: None,
            finished_at: None,
            error: None,
            dispatched_at: None,
            resolution: None,
            resolved_by: None,
            resolved_at: None,
        };
        self.h
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(self.b.session_id),
                    self.h.now(),
                    DomainEvent::ToolCallRequested(ToolCallRequested {
                        operation_id: operation.id,
                        tool_name: "patch".into(),
                        arguments: ContentRef::inline("{}").unwrap(),
                        place: None,
                    }),
                )
                .id(self.h.world.next_id())
                .principal(self.b.principal_id)
                .session(self.b.session_id)
                .task(self.b.task_id)
                .agent(self.b.agent_id)
                .workspace(folder)
                .build(),
                vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
            )
            .unwrap();
        self.commit(
            StreamRef::operation(operation.id),
            DomainEvent::OperationStarted(OperationStarted {
                operation_id: operation.id,
                kind: "patch".into(),
                recovery_strategy: RecoveryStrategy::JournalReconcile,
            }),
            vec![StateMutation::SetOperationStatus {
                operation_id: operation.id,
                status: OperationStatus::Started,
                error: None,
            }],
        );
        operation.id
    }

    /// Mark `operation` dispatched, naming `files`.
    fn mark(&self, operation: OperationId, files: Vec<DispatchedFile>) {
        self.commit(
            StreamRef::operation(operation),
            DomainEvent::OperationDispatched(OperationDispatched {
                operation_id: operation,
                files,
            }),
            vec![StateMutation::DispatchOperation {
                operation_id: operation,
            }],
        );
    }

    /// End `operation` as `status`, by the event that records it.
    fn end(&self, operation: OperationId, status: OperationStatus) {
        let payload = match status {
            OperationStatus::Completed => DomainEvent::OperationCompleted(OperationCompleted {
                operation_id: operation,
                observation: ContentRef::inline("patched").unwrap(),
                sources: Vec::new(),
                evidence_authority: None,
            }),
            OperationStatus::Cancelled => DomainEvent::OperationCancelled(OperationCancelled {
                operation_id: operation,
                reason: "a fixture".into(),
            }),
            _ => DomainEvent::OperationFailed(OperationFailed {
                operation_id: operation,
                status,
                error: "a fixture".into(),
            }),
        };
        self.commit(
            StreamRef::operation(operation),
            payload,
            vec![StateMutation::SetOperationStatus {
                operation_id: operation,
                status,
                error: None,
            }],
        );
    }

    /// A patch in `folder` marked with `files` and completed.
    fn patched(&self, folder: WorkspaceId, files: Vec<DispatchedFile>) -> OperationId {
        let operation = self.started(folder);
        self.mark(operation, files);
        self.end(operation, OperationStatus::Completed);
        operation
    }

    /// What could have written `path` of `folder`, over the whole ledger.
    fn writer(&self, folder: WorkspaceId, path: &str) -> Option<InstructionWriter> {
        instruction::writers_since(&self.h.db.reader().unwrap(), folder, path, None).unwrap()
    }
}

/// A file of a mark, named `path` and reaching `target`.
fn file(path: &str, target: Option<&str>) -> DispatchedFile {
    DispatchedFile {
        path: path.into(),
        before: Some("blake3:aa".into()),
        after: Some("blake3:bb".into()),
        target: target.map(Into::into),
    }
}

// A patch counts as a file's writer only when its mark names that file as a
// target, through whatever link the path it named passed: a patch of
// `CLAUDE.md` reaching `AGENTS.md` wrote `AGENTS.md`, not `CLAUDE.md`, and no
// other file of the folder.
#[test]
fn a_patch_counts_as_a_files_writer_only_when_its_mark_names_that_file_as_its_target() {
    let ledger = Ledger::new();
    let folder = ledger.folder("/home/user/repo");
    ledger.patched(folder, vec![file("CLAUDE.md", Some("AGENTS.md"))]);
    assert_eq!(
        ledger.writer(folder, "AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );
    for untouched in ["CLAUDE.md", "docs/AGENTS.md", "notes.md"] {
        assert_eq!(ledger.writer(folder, untouched), None, "{untouched}");
    }

    let other = ledger.folder("/home/user/elsewhere");
    ledger.patched(other, vec![file("d/AGENTS.md", Some("docs/AGENTS.md"))]);
    assert_eq!(
        ledger.writer(other, "docs/AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );
    assert_eq!(ledger.writer(other, "AGENTS.md"), None);
    assert_eq!(ledger.writer(other, "d/AGENTS.md"), None);
}

// A rename changes two files, and its mark names both; a rename away from an
// instruction file and one onto it each count as its writer, whichever side of
// the mark names it.
#[test]
fn a_rename_onto_or_away_from_a_file_counts_as_its_writer() {
    let ledger = Ledger::new();
    let away = ledger.folder("/home/user/away");
    ledger.patched(
        away,
        vec![
            file("CLAUDE.md", Some("AGENTS.md")),
            file("old-rules.md", Some("old-rules.md")),
        ],
    );
    assert_eq!(
        ledger.writer(away, "AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );

    let onto = ledger.folder("/home/user/onto");
    ledger.patched(
        onto,
        vec![
            file("draft.md", Some("draft.md")),
            file("d/AGENTS.md", Some("docs/AGENTS.md")),
        ],
    );
    assert_eq!(
        ledger.writer(onto, "docs/AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );
    assert_eq!(ledger.writer(onto, "AGENTS.md"), None);
}

// A mark that names no target, as one written before marks named theirs, leaves
// what its patch wrote unknown, so it counts for every file of its folder.
#[test]
fn a_mark_naming_no_target_counts_for_every_file_of_its_folder() {
    let ledger = Ledger::new();
    let folder = ledger.folder("/home/user/repo");
    ledger.patched(folder, vec![file("notes.md", None)]);
    for path in ["AGENTS.md", "docs/AGENTS.md", "notes.md"] {
        assert_eq!(
            ledger.writer(folder, path),
            Some(InstructionWriter::FileTool),
            "{path}"
        );
    }
    // A mark of several files counts when any one of them names none.
    let mixed = ledger.folder("/home/user/mixed");
    ledger.patched(
        mixed,
        vec![file("notes.md", Some("notes.md")), file("draft.md", None)],
    );
    assert_eq!(
        ledger.writer(mixed, "AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );
    // A patch's mark naming no file at all says nothing of what it wrote.
    let bare = ledger.folder("/home/user/bare");
    ledger.patched(bare, Vec::new());
    assert_eq!(
        ledger.writer(bare, "AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );
}

// A patch started and not yet marked has written nothing yet but may be about
// to, and its targets are not known, so it counts, failing closed, until its
// mark names another file; one that ended `FAILED` or `CANCELLED` unmarked
// never wrote.
#[test]
fn a_started_patch_counts_until_its_mark_and_one_that_ended_unmarked_never() {
    let ledger = Ledger::new();
    let folder = ledger.folder("/home/user/repo");
    let running = ledger.started(folder);
    assert_eq!(
        ledger.writer(folder, "AGENTS.md"),
        Some(InstructionWriter::FileTool),
        "started and not yet marked"
    );
    ledger.mark(running, vec![file("notes.md", Some("notes.md"))]);
    assert_eq!(
        ledger.writer(folder, "AGENTS.md"),
        None,
        "marked, naming another file, though still running"
    );
    ledger.end(running, OperationStatus::Completed);
    assert_eq!(ledger.writer(folder, "AGENTS.md"), None);

    for status in [OperationStatus::Failed, OperationStatus::Cancelled] {
        let ended = ledger.folder(&format!("/home/user/{status:?}"));
        let refused = ledger.started(ended);
        ledger.end(refused, status);
        assert_eq!(ledger.writer(ended, "AGENTS.md"), None, "{status:?}");
    }
}

// A patch that completed unmarked ran before the host wrote marks, and an
// operation that was running when migration ran was given its row's mark with
// none in the ledger; what either wrote is not known, so each counts.
#[test]
fn a_patch_from_before_marks_were_written_counts_for_every_file() {
    let ledger = Ledger::new();
    let completed = ledger.folder("/home/user/completed");
    let before_marks = ledger.started(completed);
    ledger.end(before_marks, OperationStatus::Completed);
    assert_eq!(
        ledger.writer(completed, "AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );

    let migrated = ledger.folder("/home/user/migrated");
    let running_then = ledger.started(migrated);
    // Migration: `dispatched_at` from `started_at`, and no
    // `operation.dispatched` in the ledger.
    let raw = rusqlite::Connection::open(ledger.h.db.path()).unwrap();
    raw.execute(
        "UPDATE operations SET dispatched_at = started_at WHERE id = ?1",
        [running_then.to_string()],
    )
    .unwrap();
    drop(raw);
    ledger.end(running_then, OperationStatus::Cancelled);
    assert_eq!(
        ledger.writer(migrated, "AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );
}

// A target names a file of its own folder, and two folders one within the other
// are two roots over the same files, so a target is compared with the file's
// path as each folder names it: the enclosing folder's `pkg/AGENTS.md` is the
// nested folder's `AGENTS.md`, and the enclosing folder's own `AGENTS.md` is
// not.
#[test]
fn a_target_is_compared_in_each_overlapping_folder_with_the_path_translated_into_it() {
    let ledger = Ledger::new();
    let outer = ledger.folder("/home/user/repo");
    let inner = ledger.folder("/home/user/repo/pkg");
    ledger.patched(outer, vec![file("AGENTS.md", Some("AGENTS.md"))]);
    assert_eq!(ledger.writer(inner, "AGENTS.md"), None);
    assert_eq!(
        ledger.writer(outer, "AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );
    assert_eq!(ledger.writer(outer, "pkg/AGENTS.md"), None);

    ledger.patched(outer, vec![file("p/AGENTS.md", Some("pkg/AGENTS.md"))]);
    assert_eq!(
        ledger.writer(inner, "AGENTS.md"),
        Some(InstructionWriter::FileTool),
        "the enclosing folder's patch of pkg/AGENTS.md"
    );

    let other = ledger.folder("/home/user/other");
    let nested = ledger.folder("/home/user/other/pkg");
    ledger.patched(nested, vec![file("AGENTS.md", Some("AGENTS.md"))]);
    assert_eq!(
        ledger.writer(other, "pkg/AGENTS.md"),
        Some(InstructionWriter::FileTool),
        "the nested folder's patch of its AGENTS.md"
    );
    assert_eq!(ledger.writer(other, "AGENTS.md"), None);
}

// A folder recorded under another spelling of the same directory, as a folder
// that folds case takes it, reaches the reading folder's files, so its patch of
// the file counts; a folder of another name does not.
#[test]
fn a_folder_recorded_under_another_spelling_of_the_same_directory_reaches_its_files() {
    let ledger = Ledger::new();
    let reading = ledger.folder("/mnt/usb/proj");
    let spelled = ledger.folder("/mnt/usb/PROJ");
    let other = ledger.folder("/mnt/usb/prog");
    ledger.patched(other, vec![file("AGENTS.md", Some("AGENTS.md"))]);
    assert_eq!(ledger.writer(reading, "AGENTS.md"), None);
    ledger.patched(spelled, vec![file("AGENTS.md", Some("AGENTS.md"))]);
    assert_eq!(
        ledger.writer(reading, "AGENTS.md"),
        Some(InstructionWriter::FileTool)
    );
}

// A patch that wrote in place to a file with another hard link names no target,
// and a hard link may lead out of its folder, so it counts as a writer of every
// folder's files, a sibling's or a nested folder's that does not hold the
// file's path among them; one in such a folder that names its target does not.
#[test]
fn a_write_in_place_through_a_hard_link_counts_in_every_folder_not_only_its_own() {
    let ledger = Ledger::new();
    let reading = ledger.folder("/home/user/repo");
    let nested = ledger.folder("/home/user/repo/sub");
    let sibling = ledger.folder("/home/user/elsewhere");
    ledger.patched(nested, vec![file("notes.md", Some("notes.md"))]);
    ledger.patched(sibling, vec![file("notes.md", Some("notes.md"))]);
    assert_eq!(ledger.writer(reading, "AGENTS.md"), None);
    ledger.patched(nested, vec![file("notes.md", None)]);
    assert_eq!(
        ledger.writer(reading, "AGENTS.md"),
        Some(InstructionWriter::FileTool),
        "a nested folder's write through a hard link"
    );

    let ledger = Ledger::new();
    let reading = ledger.folder("/home/user/repo");
    let sibling = ledger.folder("/home/user/elsewhere");
    ledger.patched(sibling, vec![file("notes.md", None)]);
    assert_eq!(
        ledger.writer(reading, "AGENTS.md"),
        Some(InstructionWriter::FileTool),
        "a sibling folder's write through a hard link"
    );
}
