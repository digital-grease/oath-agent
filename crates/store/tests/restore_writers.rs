//! Who could have made each change of a restore point's span, scoped to its
//! session, and `writers_since` for an instruction file gaining a restore.
//!
//! Each ledger is written by hand, as `instruction_writers` writes its own,
//! so each shape the judgment reads is exactly the one under test: two
//! sessions' root agents working in one folder, their patches and their
//! marks, their processes with the folder writable or not, the first's
//! kernel and its executions, the agents' and the person's publishes, the
//! quarantine giving back a directory's mode, and a restore's own span.

use std::collections::BTreeMap;

use crate::common;

use common::{Bootstrap, Harness, another};
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::event::{
    ChangeSetCreated, ChangeSetPublishStarted, ChangeSetPublished, ContentRef, DispatchedFile,
    DomainEvent, GlobalSeq, KernelStarted, NewEvent, OperationCompleted, OperationDispatched,
    OperationStarted, ProcessEnded, ProcessStarted, ProtectedPathAttempt, RestoreStarted,
    StreamRef, ToolCallRequested, TurnStarted, WorkspaceCreated,
};
use oath_core::ids::{OperationId, ProcessId, RestoreId, WorkspaceId};
use oath_core::kernel::{KernelStatus, PythonKernel};
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::restore::{
    ChangeWriter, EntryKind, EntryState, LeftOutDirectory, RestoreCoverage, RestoreJournal,
    RestoreJournalStatus, RestorePoint, RestorePointReason, RestorePointStatus, RestoreTarget,
    WorkspaceScan, WorkspaceScanStatus,
};
use oath_core::sandbox::{
    MountAccess, MountSource, NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind,
    SandboxMount, SandboxSpec, SandboxStatus,
};
use oath_core::session::{Turn, TurnStatus};
use oath_core::workspace::{
    ChangeSetStatus, FileChange, FileChangeKind, InstructionWriter, PublishJournal,
    PublishJournalStatus, Workspace, WorkspaceBackendKind, WorkspaceChangeSet, WorkspaceMode,
    WorkspaceStatus,
};
use oath_store::StateMutation;
use oath_store::artifact::{ArtifactStore as _, PutRequest};
use oath_store::repository::instruction;
use oath_store::repository::process::ProcessEnd;
use oath_store::repository::restore_writers::{self, Span, SpanChange};

/// A ledger of two sessions' root agents in one folder.
struct Scene {
    h: Harness,
    a: Bootstrap,
    b: Bootstrap,
    folder: WorkspaceId,
}

fn digest(byte: u8) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
}

/// A file the span left, its content `byte`'s.
fn file(byte: u8) -> EntryState {
    EntryState {
        kind: EntryKind::File,
        mode: Some(0o644),
        size: Some(10),
        digest: Some(digest(byte)),
        link_target: None,
        identity: None,
        not_kept: None,
    }
}

/// A mark's record of a write to `path` leaving content `byte`'s.
fn wrote(path: &str, byte: u8) -> DispatchedFile {
    DispatchedFile {
        path: path.into(),
        before: None,
        after: Some(digest(byte).to_string()),
        target: Some(path.into()),
    }
}

fn spec(writable: bool) -> SandboxSpec {
    SandboxSpec {
        given: None,
        shared_loopback: false,
        landlock: None,
        secrets: Vec::new(),
        mounts: vec![SandboxMount {
            target: "/workspace".into(),
            source: MountSource::Workspace,
            host_path: None,
            access: if writable {
                MountAccess::ReadWrite
            } else {
                MountAccess::ReadOnly
            },
        }],
        network: NetworkPolicy::Off,
        limits: ResourceLimits {
            tasks_max: None,
            cpu_weight: None,
            memory_max_bytes: None,
            memory_swap_max_bytes: None,
            max_processes: 256,
            max_open_files: 1024,
            max_file_size_bytes: 1 << 30,
            core_dump_bytes: 0,
        },
        environment: vec!["PATH".into()],
        syscall_filter: None,
        path: Vec::new(),
        browser: None,
    }
}

impl Scene {
    fn new() -> Self {
        let h = Harness::new();
        let a = h.bootstrap();
        let b = another(&h, &a);
        for session in [&a, &b] {
            h.writer
                .commit(
                    h.user_message(session.session_id, "work"),
                    vec![StateMutation::SetSessionRootAgent {
                        session_id: session.session_id,
                        root_agent_id: session.agent_id,
                        expected_version: 1,
                    }],
                )
                .unwrap();
        }
        let mut scene = Self {
            h,
            a,
            b,
            folder: WorkspaceId::generate(),
        };
        scene.folder = scene.root("/repo");
        scene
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

    /// A folder the host recorded at `path`.
    fn root(&self, path: &str) -> WorkspaceId {
        let workspace = Workspace {
            id: self.h.world.next_id(),
            backend: WorkspaceBackendKind::HostDirectory,
            host_path: Some(path.to_owned()),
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

    /// The ledger's head: a span's bound.
    fn head(&self) -> GlobalSeq {
        let seq: i64 = self
            .h
            .db
            .reader()
            .unwrap()
            .query_row("SELECT MAX(global_seq) FROM events", [], |row| row.get(0))
            .unwrap();
        GlobalSeq::new(u64::try_from(seq).unwrap())
    }

    /// An operation of `who`'s root agent, `kind`, asked for by a
    /// `tool.call.requested` in `folder`, or by nothing when `asked` is
    /// unset, and started.
    fn operation(
        &self,
        who: &Bootstrap,
        kind: &str,
        folder: WorkspaceId,
        asked: bool,
    ) -> OperationId {
        let operation = Operation {
            id: self.h.world.next_id(),
            kind: kind.into(),
            principal_id: who.principal_id,
            agent_id: asked.then_some(who.agent_id),
            task_id: Some(who.task_id),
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
        let mut event = NewEvent::builder(
            StreamRef::session(who.session_id),
            self.h.now(),
            DomainEvent::ToolCallRequested(ToolCallRequested {
                operation_id: operation.id,
                tool_name: kind.into(),
                arguments: ContentRef::inline("{}").unwrap(),
                place: None,
            }),
        )
        .id(self.h.world.next_id())
        .principal(who.principal_id)
        .session(who.session_id)
        .task(who.task_id)
        .workspace(folder);
        if asked {
            event = event.agent(who.agent_id);
            self.h
                .writer
                .commit(
                    event.build(),
                    vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
                )
                .unwrap();
        } else {
            // The person's own act: no call names it.
            self.h
                .writer
                .commit(
                    self.h.user_message(who.session_id, "the person publishes"),
                    vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
                )
                .unwrap();
        }
        self.commit(
            StreamRef::operation(operation.id),
            DomainEvent::OperationStarted(OperationStarted {
                operation_id: operation.id,
                kind: kind.into(),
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

    fn complete(&self, operation: OperationId) {
        self.commit(
            StreamRef::operation(operation),
            DomainEvent::OperationCompleted(OperationCompleted {
                operation_id: operation,
                observation: ContentRef::inline("done").unwrap(),
                sources: Vec::new(),
                evidence_authority: None,
            }),
            vec![StateMutation::SetOperationStatus {
                operation_id: operation,
                status: OperationStatus::Completed,
                error: None,
            }],
        );
    }

    /// `who`'s root agent's patch in `folder`, marked with `files` and
    /// completed.
    fn patched(&self, who: &Bootstrap, folder: WorkspaceId, files: Vec<DispatchedFile>) {
        let operation = self.operation(who, "patch", folder, true);
        self.mark(operation, files);
        self.complete(operation);
    }

    /// A process of `who`'s in `folder`, its sandbox mounting the folder
    /// writable or not, started.
    fn process(&self, who: &Bootstrap, folder: WorkspaceId, writable: bool) -> ProcessId {
        let sandbox = Sandbox {
            id: self.h.world.next_id(),
            backend: SandboxBackendKind::Bubblewrap,
            workspace_id: Some(folder),
            task_id: Some(who.task_id),
            spec_digest: digest(3),
            spec: spec(writable),
            status: SandboxStatus::Active,
            created_at: self.h.now(),
            ended_at: None,
            plugin_instance_id: None,
        };
        let process = Process {
            by_person: false,
            applied_syscall_filter: None,
            limit_reached: None,
            id: self.h.world.next_id(),
            owner_agent_id: Some(who.agent_id),
            task_id: Some(who.task_id),
            workspace_id: Some(folder),
            sandbox_id: sandbox.id,
            operation_id: None,
            command: CommandLine {
                program: "make".into(),
                args: Vec::new(),
            },
            lifecycle_class: ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status: ProcessStatus::Running,
            started_at: self.h.now(),
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
            plugin_instance_id: None,
        };
        self.commit(
            StreamRef::task(who.task_id),
            DomainEvent::ProcessStarted(ProcessStarted {
                applied_syscall_filter: None,
                process_id: process.id,
                sandbox_id: sandbox.id,
                backend: sandbox.backend,
                spec_digest: sandbox.spec_digest.clone(),
                command: process.command.clone(),
                lifecycle_class: process.lifecycle_class,
                operation_id: None,
            }),
            vec![
                StateMutation::InsertSandbox(Box::new(sandbox)),
                StateMutation::InsertProcess(Box::new(process.clone())),
            ],
        );
        process.id
    }

    fn end_process(&self, who: &Bootstrap, process_id: ProcessId) {
        let end = ProcessEnd {
            by_person: false,
            limit_reached: None,
            status: ProcessStatus::Exited,
            exit_code: Some(0),
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        };
        self.commit(
            StreamRef::task(who.task_id),
            DomainEvent::ProcessEnded(ProcessEnded {
                by_person: false,
                limit_reached: None,
                process_id,
                status: end.status,
                exit_code: end.exit_code,
                stdout_artifact_id: None,
                stderr_artifact_id: None,
            }),
            vec![StateMutation::EndProcess { process_id, end }],
        );
    }

    /// `who`'s kernel, its process mounting `folder` writable.
    fn kernel(&self, who: &Bootstrap, folder: WorkspaceId) {
        let process = self.process(who, folder, true);
        let kernel = PythonKernel {
            id: self.h.world.next_id(),
            session_id: who.session_id,
            agent_id: who.agent_id,
            workspace_id: folder,
            process_id: process,
            runtime_id: "blake3:runtime".into(),
            runtime_version: "3.13.7".into(),
            package_fingerprint: "blake3:packages".into(),
            protocol_version: "1.0".into(),
            restored_from_snapshot_id: None,
            status: KernelStatus::Running,
            started_at: self.h.now(),
            ended_at: None,
            end_reason: None,
        };
        self.commit(
            StreamRef::session(who.session_id),
            DomainEvent::KernelStarted(KernelStarted::from(&kernel)),
            vec![StateMutation::InsertKernel(Box::new(kernel))],
        );
    }

    /// A publish into `folder` of a change set holding `paths`: the agent's
    /// of `who`, its operation named by a `tool.call.requested`, or with
    /// `asked` unset the person's, its operation named by none. Started and
    /// completed.
    fn publish(&self, who: &Bootstrap, folder: WorkspaceId, paths: &[&str], asked: bool) {
        self.publishing(who, folder, paths, asked, true);
    }

    /// A publish as [`Self::publish`], completed or left publishing.
    fn publishing(
        &self,
        who: &Bootstrap,
        folder: WorkspaceId,
        paths: &[&str],
        asked: bool,
        complete: bool,
    ) {
        let content = self
            .h
            .artifacts
            .put(
                b"published",
                PutRequest::new(ArtifactKind::Blob, "text/plain"),
            )
            .unwrap()
            .id;
        let view = Workspace {
            id: self.h.world.next_id(),
            backend: WorkspaceBackendKind::Copy,
            host_path: None,
            base_ref: Some(digest(9).to_string()),
            base_manifest_artifact_id: Some(content),
            parent_workspace_id: Some(folder),
            mode: WorkspaceMode::OverlayRw,
            owner_agent_id: None,
            status: WorkspaceStatus::Ready,
            created_at: self.h.now(),
            ended_at: None,
        };
        self.commit(
            StreamRef::workspace(view.id),
            DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&view)),
            vec![StateMutation::InsertWorkspace(Box::new(view.clone()))],
        );
        let changeset = WorkspaceChangeSet {
            id: self.h.world.next_id(),
            source_workspace_id: view.id,
            target_workspace_id: folder,
            base_ref: digest(9).to_string(),
            file_changes: paths
                .iter()
                .map(|path| FileChange {
                    path: (*path).to_owned(),
                    kind: FileChangeKind::Modified,
                    base_hash: Some(digest(1)),
                    target_hash: Some(digest(2)),
                    executable: Some(false),
                    content_artifact_id: Some(content),
                })
                .collect(),
            diff_artifact_id: content,
            test_artifact_ids: Vec::new(),
            status: ChangeSetStatus::Created,
            reviewed_revision: None,
            excluded_paths: Vec::new(),
            created_at: self.h.now(),
        };
        self.commit(
            StreamRef::workspace(view.id),
            DomainEvent::ChangeSetCreated(ChangeSetCreated::from(&changeset)),
            vec![StateMutation::InsertChangeSet(Box::new(changeset.clone()))],
        );
        let operation = self.operation(who, "changeset.publish", folder, asked);
        let journal = PublishJournal {
            id: self.h.world.next_id(),
            changeset_id: changeset.id,
            target_workspace_id: folder,
            operation_id: operation,
            backups: Vec::new(),
            status: PublishJournalStatus::Open,
            started_at: self.h.now(),
            ended_at: None,
        };
        self.commit(
            StreamRef::workspace(view.id),
            DomainEvent::ChangeSetPublishStarted(ChangeSetPublishStarted {
                changeset_id: changeset.id,
                journal_id: journal.id,
                operation_id: operation,
            }),
            vec![StateMutation::StartPublish(Box::new(journal.clone()))],
        );
        if !complete {
            return;
        }
        self.commit(
            StreamRef::workspace(view.id),
            DomainEvent::ChangeSetPublished(ChangeSetPublished {
                changeset_id: changeset.id,
                journal_id: journal.id,
            }),
            vec![StateMutation::CompletePublish {
                changeset_id: changeset.id,
                journal_id: journal.id,
            }],
        );
        self.complete(operation);
    }

    /// The quarantine giving back `dirs`' modes in `folder`, after a
    /// process of `who`'s closed them.
    fn quarantine(&self, who: &Bootstrap, folder: WorkspaceId, dirs: &[&str]) {
        let process = self.process(who, folder, true);
        self.commit(
            StreamRef::workspace(folder),
            DomainEvent::ProtectedPathAttempt(ProtectedPathAttempt {
                process_id: process,
                workspace_id: folder,
                operation_id: None,
                paths: Vec::new(),
                count: 0,
                modes_restored: dirs.iter().map(|d| (*d).to_owned()).collect(),
                incomplete: false,
            }),
            Vec::new(),
        );
        self.end_process(who, process);
    }

    /// `who`'s span in the folder from `after` to now, judged at `paths`,
    /// each left at `left`.
    fn writers(
        &self,
        who: &Bootstrap,
        after: GlobalSeq,
        changes: &[(&str, Option<&EntryState>)],
    ) -> Vec<ChangeWriter> {
        self.writers_in(
            who,
            self.folder,
            after,
            Some(self.head()),
            None,
            changes,
            &BTreeMap::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn writers_in(
        &self,
        who: &Bootstrap,
        folder: WorkspaceId,
        after: GlobalSeq,
        until: Option<GlobalSeq>,
        restore: Option<RestoreId>,
        changes: &[(&str, Option<&EntryState>)],
        restored: &BTreeMap<String, Option<EntryState>>,
    ) -> Vec<ChangeWriter> {
        let changes: Vec<SpanChange<'_>> = changes
            .iter()
            .map(|(path, left)| SpanChange { path, left: *left })
            .collect();
        restore_writers::change_writers(
            &self.h.db.reader().unwrap(),
            &Span {
                session_id: who.session_id,
                workspace_id: folder,
                after,
                until,
                restore,
            },
            &changes,
            restored,
        )
        .unwrap()
    }

    /// What `writers_since` finds for the folder's `path` since `after`.
    fn since(&self, path: &str, after: GlobalSeq) -> Option<InstructionWriter> {
        instruction::writers_since(&self.h.db.reader().unwrap(), self.folder, path, Some(after))
            .unwrap()
    }
}

// What another session's agent, process or publish could have written in the
// span is OTHER_SESSION, never the session's own, a session deleted in the span
// OTHER_SESSION too, and a person's publish PERSON_PUBLISH; the session's own
// patch, publish and process are its own and agree path by path with
// `writers_since`, which judges the whole folder, where neither narrowing
// applies.
#[test]
fn another_sessions_writes_are_never_the_sessions_own() {
    let s = Scene::new();
    let (a, b) = (s.a, s.b);
    let f = file(2);

    // The session's own, each alone in a span of its own.
    let after = s.head();
    s.patched(&a, s.folder, vec![wrote("src/lib.rs", 2)]);
    assert_eq!(
        s.writers(
            &a,
            after,
            &[("src/lib.rs", Some(&f)), ("README.md", Some(&f))]
        ),
        [ChangeWriter::FileTool, ChangeWriter::None]
    );
    assert_eq!(
        s.since("src/lib.rs", after),
        Some(InstructionWriter::FileTool)
    );
    assert_eq!(s.since("README.md", after), None);

    let after = s.head();
    s.publish(&a, s.folder, &["docs/a.md"], true);
    assert_eq!(
        s.writers(&a, after, &[("docs/a.md", Some(&f))]),
        [ChangeWriter::ChangeSet]
    );
    assert_eq!(
        s.since("docs/a.md", after),
        Some(InstructionWriter::ChangeSet)
    );

    let after = s.head();
    let running = s.process(&a, s.folder, true);
    assert_eq!(
        s.writers(&a, after, &[("build/out", Some(&f))]),
        [ChangeWriter::Process]
    );
    assert_eq!(
        s.since("build/out", after),
        Some(InstructionWriter::Process)
    );
    s.end_process(&a, running);

    // A process that mounts the folder read-only writes nothing of it.
    let after = s.head();
    let reading = s.process(&a, s.folder, false);
    assert_eq!(
        s.writers(&a, after, &[("build/out", Some(&f))]),
        [ChangeWriter::None]
    );
    assert_eq!(s.since("build/out", after), None);
    s.end_process(&a, reading);

    // Another session's: never the session's.
    let after = s.head();
    s.patched(&b, s.folder, vec![wrote("src/lib.rs", 2)]);
    assert_eq!(
        s.writers(&a, after, &[("src/lib.rs", Some(&f))]),
        [ChangeWriter::OtherSession]
    );
    assert_eq!(
        s.since("src/lib.rs", after),
        Some(InstructionWriter::FileTool)
    );
    assert_eq!(
        s.writers(&b, after, &[("src/lib.rs", Some(&f))]),
        [ChangeWriter::FileTool],
        "and the other session's own"
    );

    let after = s.head();
    s.publish(&b, s.folder, &["docs/a.md"], true);
    assert_eq!(
        s.writers(
            &a,
            after,
            &[("docs/a.md", Some(&f)), ("docs/b.md", Some(&f))]
        ),
        [ChangeWriter::OtherSession, ChangeWriter::None]
    );

    let after = s.head();
    let theirs = s.process(&b, s.folder, true);
    assert_eq!(
        s.writers(&a, after, &[("build/out", Some(&f))]),
        [ChangeWriter::OtherSession]
    );
    s.end_process(&b, theirs);

    // The person's publish.
    let after = s.head();
    s.publish(&a, s.folder, &["notes.md"], false);
    assert_eq!(
        s.writers(&a, after, &[("notes.md", Some(&f))]),
        [ChangeWriter::PersonPublish]
    );
    assert_eq!(
        s.since("notes.md", after),
        Some(InstructionWriter::ChangeSet)
    );
    // A publish that ended before a span is none of its writers.
    let later = s.head();
    s.h.writer
        .commit(s.h.user_message(a.session_id, "later"), Vec::new())
        .unwrap();
    assert_eq!(
        s.writers(&a, later, &[("notes.md", Some(&f))]),
        [ChangeWriter::None]
    );
    // One publishing still, begun before the span, may write in it.
    s.publishing(&a, s.folder, &["open.md"], false, false);
    let later = s.head();
    s.h.writer
        .commit(s.h.user_message(a.session_id, "later"), Vec::new())
        .unwrap();
    assert_eq!(
        s.writers(&a, later, &[("open.md", Some(&f))]),
        [ChangeWriter::PersonPublish]
    );

    // A session deleted in the span took its records with it.
    let after = s.head();
    let c = another(&s.h, &a);
    s.h.writer
        .delete_session(c.session_id, c.principal_id, &|_, _, _| {
            oath_core::memory::UnitInterval::new(0.5).unwrap()
        })
        .unwrap();
    assert_eq!(
        s.writers(&a, after, &[("anything", Some(&f))]),
        [ChangeWriter::OtherSession]
    );
    assert_eq!(
        s.since("anything", after),
        Some(InstructionWriter::DeletedSession)
    );

    // Another session's patch in a folder within this one reaches the
    // same file by another path.
    let sub = s.root("/repo/sub");
    let after = s.head();
    s.patched(&b, sub, vec![wrote("a.md", 2)]);
    assert_eq!(
        s.writers(&a, after, &[("sub/a.md", Some(&f)), ("a.md", Some(&f))]),
        [ChangeWriter::OtherSession, ChangeWriter::None]
    );

    // The session's own patch in another folder, writing in place to a
    // file with another hard link, its mark naming no target, may have
    // written any file here; one naming its target wrote that alone.
    let elsewhere = s.root("/elsewhere");
    let after = s.head();
    s.patched(
        &a,
        elsewhere,
        vec![DispatchedFile {
            target: None,
            ..wrote("linked", 2)
        }],
    );
    s.patched(&a, elsewhere, vec![wrote("plain", 2)]);
    assert_eq!(
        s.writers(&a, after, &[("hard", Some(&f))]),
        [ChangeWriter::FileTool]
    );
    let after = s.head();
    s.patched(&a, elsewhere, vec![wrote("plain", 2)]);
    assert_eq!(
        s.writers(&a, after, &[("plain", Some(&f))]),
        [ChangeWriter::None]
    );
}

// "When both could have": a path this session and another could both have
// changed is the session's only where a mark of its own in the span names it
// with an `after` that is the entry the span left, and no mark of the other
// session's in the span names it at all, whatever its digest; a process of the
// session's alone, a mark of the other's, both marks or neither is
// OTHER_SESSION.
#[test]
fn a_path_both_sessions_could_have_changed_is_the_sessions_only_by_its_own_mark() {
    let s = Scene::new();
    let (a, b) = (s.a, s.b);
    let left = file(2);

    // The other session's process ran writable through the span: the
    // session's own mark leaving exactly what the span left is its own.
    let theirs = s.process(&b, s.folder, true);
    let after = s.head();
    s.patched(
        &a,
        s.folder,
        vec![wrote("src/lib.rs", 2), wrote("src/old.rs", 7)],
    );
    assert_eq!(
        s.writers(
            &a,
            after,
            &[("src/lib.rs", Some(&left)), ("src/old.rs", Some(&left))]
        ),
        [ChangeWriter::FileTool, ChangeWriter::OtherSession],
        "its after the entry left, and an after that is not"
    );
    // A removal its mark records, the span leaving the path gone.
    let after = s.head();
    s.patched(
        &a,
        s.folder,
        vec![DispatchedFile {
            path: "gone.txt".into(),
            before: Some(digest(4).to_string()),
            after: None,
            target: Some("gone.txt".into()),
        }],
    );
    assert_eq!(
        s.writers(&a, after, &[("gone.txt", None)]),
        [ChangeWriter::FileTool]
    );
    // A mark with no target is no mark naming the path as one.
    let after = s.head();
    s.patched(
        &a,
        s.folder,
        vec![DispatchedFile {
            target: None,
            ..wrote("linked.txt", 2)
        }],
    );
    assert_eq!(
        s.writers(&a, after, &[("linked.txt", Some(&left))]),
        [ChangeWriter::OtherSession]
    );
    // A content the span left that no mark can name, a directory.
    let after = s.head();
    s.patched(&a, s.folder, vec![wrote("dir", 2)]);
    let directory = EntryState {
        kind: EntryKind::Directory,
        mode: Some(0o755),
        size: None,
        digest: None,
        link_target: None,
        identity: None,
        not_kept: None,
    };
    assert_eq!(
        s.writers(&a, after, &[("dir", Some(&directory))]),
        [ChangeWriter::OtherSession]
    );
    // Nor is a mark's removal of a file one of a directory left there.
    let after = s.head();
    s.patched(
        &a,
        s.folder,
        vec![DispatchedFile {
            path: "became_dir".into(),
            before: Some(digest(4).to_string()),
            after: None,
            target: Some("became_dir".into()),
        }],
    );
    assert_eq!(
        s.writers(&a, after, &[("became_dir", Some(&directory))]),
        [ChangeWriter::OtherSession]
    );
    s.end_process(&b, theirs);

    // The other session's mark names the path, whatever its digest: even
    // one leaving the same content, and even with the session's own exact
    // mark beside it.
    for theirs in [2u8, 9] {
        let after = s.head();
        s.patched(&a, s.folder, vec![wrote("src/lib.rs", 2)]);
        s.patched(&b, s.folder, vec![wrote("src/lib.rs", theirs)]);
        assert_eq!(
            s.writers(&a, after, &[("src/lib.rs", Some(&left))]),
            [ChangeWriter::OtherSession],
            "the other's mark leaving {theirs}"
        );
    }
    // Its patch started and not yet marked names every path it may write.
    let after = s.head();
    s.patched(&a, s.folder, vec![wrote("src/lib.rs", 2)]);
    let unmarked = s.operation(&b, "patch", s.folder, true);
    assert_eq!(
        s.writers(&a, after, &[("src/lib.rs", Some(&left))]),
        [ChangeWriter::OtherSession]
    );
    s.complete(unmarked);

    // Case: a long-lived process of the session, the other session patching a
    // file during its span. Never the session's.
    let ours = s.process(&a, s.folder, true);
    let after = s.head();
    s.patched(&b, s.folder, vec![wrote("theirs.md", 2)]);
    assert_eq!(
        s.writers(&a, after, &[("theirs.md", Some(&left))]),
        [ChangeWriter::OtherSession]
    );
    // Neither mark: both sessions' processes.
    let theirs = s.process(&b, s.folder, true);
    assert_eq!(
        s.writers(&a, after, &[("shared.out", Some(&left))]),
        [ChangeWriter::OtherSession]
    );
    s.end_process(&b, theirs);
    s.end_process(&a, ours);

    // A session deleted in the span may have named any path: its marks
    // went with it, so even an exact mark of the session's is not enough.
    let after = s.head();
    s.patched(&a, s.folder, vec![wrote("src/lib.rs", 2)]);
    let c = another(&s.h, &a);
    s.h.writer
        .delete_session(c.session_id, c.principal_id, &|_, _, _| {
            oath_core::memory::UnitInterval::new(0.5).unwrap()
        })
        .unwrap();
    assert_eq!(
        s.writers(&a, after, &[("src/lib.rs", Some(&left))]),
        [ChangeWriter::OtherSession]
    );

    // A person's publish of the path in the span wins over the session's
    // exact mark: undoing would put back what the person published over.
    let after = s.head();
    s.publish(&a, s.folder, &["src/lib.rs"], false);
    s.patched(&a, s.folder, vec![wrote("src/lib.rs", 2)]);
    assert_eq!(
        s.writers(&a, after, &[("src/lib.rs", Some(&left))]),
        [ChangeWriter::PersonPublish]
    );
}

// A path the session's own patch named is the session's (`FILE_TOOL`) only
// where the mark's `after` is the entry the span left. A person who saves a
// file the agent patched, inside the same span, leaves content no mark of the
// session's records: their edit is `NONE`, left and listed, or `PROCESS`, the
// stated residual, where a writable process of the session ran.
#[test]
fn a_persons_edit_after_the_agents_patch_in_its_span_is_never_the_agents() {
    let s = Scene::new();
    let a = s.a;
    let edited = file(2);

    // The agent's patch left 1; the person's save left 2.
    let after = s.head();
    s.patched(&a, s.folder, vec![wrote("notes.md", 1)]);
    assert_eq!(
        s.writers(&a, after, &[("notes.md", Some(&edited))]),
        [ChangeWriter::None]
    );
    assert_eq!(
        s.since("notes.md", after),
        Some(InstructionWriter::FileTool),
        "an instruction file's writers still count the patch"
    );
    // The agent's own later patch over the person's edit is its own again.
    s.patched(&a, s.folder, vec![wrote("notes.md", 2)]);
    assert_eq!(
        s.writers(&a, after, &[("notes.md", Some(&edited))]),
        [ChangeWriter::FileTool]
    );

    // A removal its mark records, the person making the file again.
    let after = s.head();
    s.patched(
        &a,
        s.folder,
        vec![DispatchedFile {
            path: "gone.txt".into(),
            before: Some(digest(4).to_string()),
            after: None,
            target: Some("gone.txt".into()),
        }],
    );
    assert_eq!(
        s.writers(&a, after, &[("gone.txt", Some(&edited))]),
        [ChangeWriter::None]
    );

    // A mark of a file with no target whose `after` is not what was left,
    // a mark of no files, and a patch started and never marked.
    let after = s.head();
    s.patched(
        &a,
        s.folder,
        vec![DispatchedFile {
            target: None,
            ..wrote("linked.txt", 1)
        }],
    );
    s.patched(&a, s.folder, Vec::new());
    let unmarked = s.operation(&a, "patch", s.folder, true);
    assert_eq!(
        s.writers(
            &a,
            after,
            &[("linked.txt", Some(&edited)), ("other.txt", Some(&edited))]
        ),
        [ChangeWriter::None, ChangeWriter::None]
    );
    s.complete(unmarked);

    // The residual: a writable process of the session ran in the span.
    let running = s.process(&a, s.folder, true);
    let after = s.head();
    s.patched(&a, s.folder, vec![wrote("notes.md", 1)]);
    assert_eq!(
        s.writers(&a, after, &[("notes.md", Some(&edited))]),
        [ChangeWriter::Process]
    );
    s.end_process(&a, running);
}

// The session's kernel, mounted writable, is a writer only while an execution
// of it runs in the span; `writers_since` counts it for its whole life. Another
// session's kernel counts for its whole life.
#[test]
fn the_sessions_kernel_writes_only_while_an_execution_of_it_runs() {
    let s = Scene::new();
    let (a, b) = (s.a, s.b);
    let f = file(2);
    s.kernel(&a, s.folder);

    let idle = s.head();
    s.h.writer
        .commit(s.h.user_message(a.session_id, "idle"), Vec::new())
        .unwrap();
    assert_eq!(
        s.writers(&a, idle, &[("out.csv", Some(&f))]),
        [ChangeWriter::None]
    );
    assert_eq!(s.since("out.csv", idle), Some(InstructionWriter::Process));

    // An execution in the span.
    let after = s.head();
    let execution = s.operation(&a, "python.execute", s.folder, true);
    assert_eq!(
        s.writers(&a, after, &[("out.csv", Some(&f))]),
        [ChangeWriter::Process]
    );
    s.complete(execution);
    assert_eq!(
        s.writers(&a, after, &[("out.csv", Some(&f))]),
        [ChangeWriter::Process]
    );

    // One that ended before the span began, and one that began after it
    // ended, ran in neither.
    let after = s.head();
    s.h.writer
        .commit(s.h.user_message(a.session_id, "between"), Vec::new())
        .unwrap();
    let until = s.head();
    let late = s.operation(&a, "python.execute", s.folder, true);
    assert_eq!(
        s.writers_in(
            &a,
            s.folder,
            after,
            Some(until),
            None,
            &[("out.csv", Some(&f))],
            &BTreeMap::new()
        ),
        [ChangeWriter::None]
    );
    s.complete(late);

    // Another session's kernel, idle in the span, may still have written.
    s.kernel(&b, s.folder);
    let after = s.head();
    s.h.writer
        .commit(s.h.user_message(a.session_id, "idle"), Vec::new())
        .unwrap();
    assert_eq!(
        s.writers(&a, after, &[("out.csv", Some(&f))]),
        [ChangeWriter::OtherSession]
    );
}

// A span counts what could have written inside it, from the position before its
// opening scan to the one after its closing scan: a patch that ended before it,
// or a process that started after it, is not among its writers.
#[test]
fn a_span_counts_only_what_could_have_written_inside_it() {
    let s = Scene::new();
    let a = s.a;
    let f = file(2);
    s.patched(&a, s.folder, vec![wrote("early.rs", 2)]);
    let early = s.process(&a, s.folder, true);
    s.end_process(&a, early);
    let after = s.head();
    s.h.writer
        .commit(s.h.user_message(a.session_id, "span"), Vec::new())
        .unwrap();
    let until = s.head();
    let late = s.process(&a, s.folder, true);
    s.patched(&a, s.folder, vec![wrote("late.rs", 2)]);
    assert_eq!(
        s.writers_in(
            &a,
            s.folder,
            after,
            Some(until),
            None,
            &[
                ("early.rs", Some(&f)),
                ("late.rs", Some(&f)),
                ("built", Some(&f))
            ],
            &BTreeMap::new()
        ),
        [ChangeWriter::None, ChangeWriter::None, ChangeWriter::None]
    );
    // A span still open, judged to now, counts them.
    assert_eq!(
        s.writers_in(
            &a,
            s.folder,
            after,
            None,
            None,
            &[("late.rs", Some(&f)), ("built", Some(&f))],
            &BTreeMap::new()
        ),
        [ChangeWriter::FileTool, ChangeWriter::Process]
    );
    s.end_process(&a, late);
}

// M17: a directory mode the quarantine gave back in the span is the host's, and
// left.
#[test]
fn a_mode_the_quarantine_gave_back_is_the_hosts() {
    let s = Scene::new();
    let a = s.a;
    let after = s.head();
    s.quarantine(&a, s.folder, &["hidden"]);
    let dir = EntryState {
        kind: EntryKind::Directory,
        mode: Some(0o500),
        size: None,
        digest: None,
        link_target: None,
        identity: None,
        not_kept: None,
    };
    assert_eq!(
        s.writers(&a, after, &[("hidden", Some(&dir)), ("other", Some(&dir))]),
        [ChangeWriter::Host, ChangeWriter::Process],
        "its own process closed the other"
    );
}

/// A restore of `who`'s in the folder, with its own restore point, its
/// journal naming `paths`, and its `workspace.restore.started`.
fn a_restore(s: &Scene, who: &Bootstrap, paths: &[&str]) -> RestoreId {
    let h = &s.h;
    let turn = Turn {
        agent_id: None,
        id: h.world.next_id(),
        session_id: who.session_id,
        task_id: None,
        root_agent_id: who.agent_id,
        status: TurnStatus::Running,
        trigger_event_id: h.world.next_id(),
        intent: None,
        budget_id: None,
        started_at: h.now(),
        completed_at: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(who.session_id),
                h.now(),
                DomainEvent::TurnStarted(TurnStarted {
                    turn_id: turn.id,
                    trigger_event_id: turn.trigger_event_id,
                    intent: None,
                    budget_id: None,
                }),
            )
            .session(who.session_id)
            .build(),
            vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
        )
        .unwrap();
    let scan = WorkspaceScan {
        id: h.world.next_id(),
        workspace_id: s.folder,
        seq: 1,
        whole: true,
        state_digest: None,
        status: WorkspaceScanStatus::Kept,
        coverage: RestoreCoverage::None,
        not_kept: BTreeMap::new(),
        entries: 0,
        stored_bytes: 0,
        taken_at: h.now(),
    };
    let point = RestorePoint {
        id: h.world.next_id(),
        workspace_id: s.folder,
        session_id: who.session_id,
        turn_id: Some(turn.id),
        restore_id: None,
        reason: RestorePointReason::TurnStarted,
        status: RestorePointStatus::Open,
        coverage: RestoreCoverage::None,
        opened_scan_id: scan.id,
        closed_scan_id: None,
        closed_by: None,
        checkpoint_id: None,
        changes: None,
        changes_digest: None,
        left_out: Vec::<LeftOutDirectory>::new(),
        overlapped_session_ids: Vec::new(),
        taken_at: h.now(),
        closed_at: None,
    };
    h.writer
        .commit(
            h.user_message(who.session_id, "a span"),
            vec![
                StateMutation::InsertWorkspaceScan(Box::new(scan)),
                StateMutation::InsertRestorePoint(Box::new(point.clone())),
            ],
        )
        .unwrap();
    let plan = h
        .artifacts
        .put(
            b"{\"plan\":1}",
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .unwrap()
        .id;
    let journal = RestoreJournal {
        id: h.world.next_id(),
        session_id: who.session_id,
        workspace_id: s.folder,
        requested_by: who.principal_id,
        target: RestoreTarget::Turn { turn_id: turn.id },
        plan_digest: digest(5),
        plan_artifact_id: plan,
        point_ids: vec![point.id],
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: None,
        fork_session_id: Some(h.world.next_id()),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: h.now(),
        ended_at: None,
    };
    // An undo names its checkpoint; this fixture's turn has none, so the
    // journal is written with the table's references unchecked.
    let c = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    c.pragma_update(None, "foreign_keys", "OFF").unwrap();
    c.execute(
        "INSERT INTO restore_journals (id, session_id, workspace_id, requested_by, target,
             target_turn_id, plan_digest, plan_artifact_id, checkpoint_id, fork_session_id,
             status, started_at)
         VALUES (?1, ?2, ?3, ?4, 'TURN', ?5, ?6, ?7, 'checkpoint_x', ?8, 'OPEN', ?9)",
        rusqlite::params![
            journal.id.to_string(),
            who.session_id.to_string(),
            s.folder.to_string(),
            who.principal_id.to_string(),
            turn.id.to_string(),
            journal.plan_digest.to_string(),
            plan.to_string(),
            journal.fork_session_id.unwrap().to_string(),
            h.now().to_rfc3339(),
        ],
    )
    .unwrap();
    for (n, path) in paths.iter().enumerate() {
        c.execute(
            "INSERT INTO restore_journal_paths (journal_id, ordinal, path) VALUES (?1, ?2, ?3)",
            rusqlite::params![journal.id.to_string(), i64::try_from(n).unwrap(), path],
        )
        .unwrap();
    }
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(who.session_id),
                h.now(),
                DomainEvent::RestoreStarted(RestoreStarted {
                    restore_id: journal.id,
                    target: journal.target,
                    plan_digest: journal.plan_digest.clone(),
                    plan_artifact_id: plan,
                    point_ids: vec![point.id],
                    points: 1,
                    checkpoint_id: None,
                    fork_session_id: journal.fork_session_id,
                    restores: paths.len() as u64,
                    leaves: 0,
                    requested_by: who.principal_id,
                }),
            )
            .session(who.session_id)
            .principal(who.principal_id)
            .build(),
            Vec::new(),
        )
        .unwrap();
    journal.id
}

// In a restore's own span, a path its journal names left at the entry the
// restore wrote is RESTORE; any other change while it ran, one of its paths
// left otherwise among them, is judged as in any span, so a concurrent write is
// never booked to the restore.
#[test]
fn a_restores_own_write_is_booked_to_it_only_at_the_entry_it_wrote() {
    let s = Scene::new();
    let (a, b) = (s.a, s.b);
    let after = s.head();
    let restore = a_restore(&s, &a, &["src/lib.rs", "gone.rs"]);
    let theirs = s.process(&b, s.folder, true);
    // What the restore wrote, as its plan says; a path its journal does
    // not name is never its own, whatever the caller passes.
    let wrote: BTreeMap<String, Option<EntryState>> = [
        ("src/lib.rs".to_owned(), Some(file(2))),
        ("gone.rs".to_owned(), None),
        ("unplanned.rs".to_owned(), Some(file(2))),
    ]
    .into();
    let (restored, other) = (file(2), file(3));
    assert_eq!(
        s.writers_in(
            &a,
            s.folder,
            after,
            None,
            Some(restore),
            &[
                ("src/lib.rs", Some(&restored)),
                ("gone.rs", None),
                ("src/lib.rs", Some(&other)),
                ("unplanned.rs", Some(&restored)),
            ],
            &wrote
        ),
        [
            ChangeWriter::Restore,
            ChangeWriter::Restore,
            ChangeWriter::OtherSession,
            ChangeWriter::OtherSession,
        ]
    );
    s.end_process(&b, theirs);
    // Outside a restore's own span, a journal's path is no restore's.
    assert_eq!(
        s.writers_in(
            &a,
            s.folder,
            after,
            None,
            None,
            &[("gone.rs", None)],
            &wrote
        ),
        [ChangeWriter::OtherSession]
    );
}

// A restore whose journal names an instruction file, open or started since its
// acceptance, is among the file's writers, `RESTORE`; one started before it,
// and closed, is not.
#[test]
fn a_restore_that_may_write_an_instruction_file_is_among_its_writers() {
    let s = Scene::new();
    let a = s.a;
    let before = s.head();
    let restore = a_restore(&s, &a, &["AGENTS.md"]);
    let started = s.head();
    assert_eq!(
        s.since("AGENTS.md", before),
        Some(InstructionWriter::Restore)
    );
    assert_eq!(s.since("README.md", before), None);
    // Open still: whatever it started before.
    assert_eq!(
        s.since("AGENTS.md", started),
        Some(InstructionWriter::Restore)
    );
    let c = rusqlite::Connection::open(s.h.dir.path().join("state.db")).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    c.execute(
        "UPDATE restore_journals SET status = 'COMPLETED', ended_at = started_at WHERE id = ?1",
        [restore.to_string()],
    )
    .unwrap();
    assert_eq!(
        s.since("AGENTS.md", before),
        Some(InstructionWriter::Restore)
    );
    assert_eq!(
        s.since("AGENTS.md", started),
        None,
        "closed, and started before"
    );
    // In a folder that holds this one, by its path there.
    let outer = s.root("/");
    assert_eq!(
        instruction::writers_since(
            &s.h.db.reader().unwrap(),
            outer,
            "repo/AGENTS.md",
            Some(before)
        )
        .unwrap(),
        Some(InstructionWriter::Restore)
    );
}
