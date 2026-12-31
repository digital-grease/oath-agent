//! Host records beside a task and a folder (B).
//!
//! A task's taint is recorded once per task and kind, read back whole, and
//! never cleared within its task; a session's deletion removes it with the
//! task, and an editor's server's resources and prompts with the server,
//! touching another session's taint and a folder's instruction files not at
//! all. An instruction file is a folder's, a root workspace's, its
//! acceptance timed and a person named only when one accepted it.

use crate::common;

use common::{Bootstrap, Harness, another};
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::event::{
    DomainEvent, ExtensionInstalled, InstallCause, IntegrationCatalogUpdated, NewEvent,
    OperationFailed, OperationStarted, StreamRef, TaskTainted, WorkspaceCreated,
    WorkspaceInstructionAccepted,
};
use oath_core::extension::{
    Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus, Integration,
    IntegrationConfig, IntegrationPrompt, IntegrationResource, IntegrationTransport,
    WorkspaceRequest,
};
use oath_core::ids::{ExtensionId, OperationId, TaskId};
use oath_core::memory::UnitInterval;
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::task::{TaintKind, TaskTaint};
use oath_core::workspace::{
    InstructionFile, Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus,
};
use oath_store::artifact::{ArtifactStore as _, PutRequest};
use oath_store::repository::{extension, instruction, taint};
use oath_store::{StateMutation, StoreError};

fn commit(
    h: &Harness,
    stream: StreamRef,
    payload: DomainEvent,
    mutations: Vec<StateMutation>,
) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(stream, h.now(), payload)
                .id(h.world.next_id())
                .build(),
            mutations,
        )
        .map(|_| ())
}

/// An MCP integration of the person's, or, with `session`, an editor's
/// server recorded for that session alone.
fn integration(h: &Harness, name: &str, session: Option<&Bootstrap>) -> Extension {
    let extension = Extension {
        id: h.world.next_id(),
        identity: ExtensionIdentity {
            class: ExtensionClass::ExternalIntegration,
            publisher: "user".into(),
            name: name.into(),
            version: "0.0.0".into(),
            digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![1; 32]).unwrap(),
        },
        source: if session.is_some() {
            ExtensionSource::Editor
        } else {
            ExtensionSource::User
        },
        location: format!("/config/{name}"),
        workspace_id: None,
        status: ExtensionStatus::Available,
        session_id: session.map(|b| b.session_id),
        enabled_digest: None,
        installed_identity: None,
        created_at: h.now(),
        updated_at: h.now(),
    };
    commit(
        h,
        StreamRef::extension(extension.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: extension.id,
            identity: extension.identity.clone(),
            source: extension.source,
            cause: InstallCause::Discovered,
        }),
        vec![
            StateMutation::RecordExtension(Box::new(extension.clone())),
            StateMutation::RecordIntegration(Box::new(Integration {
                extension_id: extension.id,
                name: name.into(),
                config: IntegrationConfig {
                    transport: IntegrationTransport::Stdio,
                    command: vec!["/usr/bin/server".into()],
                    directory: None,
                    url: None,
                    credential: None,
                    header: None,
                    description: None,
                    workspace: WorkspaceRequest::None,
                    read: Vec::new(),
                    include: vec!["*".into()],
                    exclude: Vec::new(),
                    resources: true,
                    prompts: true,
                    data: None,
                    declared: oath_core::extension::LaunchDeclaration::default(),
                    pin: Vec::new(),
                },
                catalog_version: 0,
                protocol_version: None,
                server_description: None,
                program: Vec::new(),
            })),
        ],
    )
    .unwrap();
    extension
}

/// A call of `b`'s, settled, so its session may be deleted.
fn read(h: &Harness, b: &Bootstrap) -> OperationId {
    let operation = Operation {
        id: h.world.next_id(),
        kind: "mcp.call".into(),
        principal_id: b.principal_id,
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        status: OperationStatus::Requested,
        idempotency_key: None,
        recovery_strategy: RecoveryStrategy::SafeRetry,
        input_ref: None,
        output_ref: None,
        requested_at: h.now(),
        started_at: None,
        finished_at: None,
        error: None,
        dispatched_at: None,
        resolution: None,
        resolved_by: None,
        resolved_at: None,
    };
    commit(
        h,
        StreamRef::operation(operation.id),
        DomainEvent::OperationStarted(OperationStarted {
            operation_id: operation.id,
            kind: operation.kind.clone(),
            recovery_strategy: operation.recovery_strategy,
        }),
        vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
    )
    .unwrap();
    for status in [OperationStatus::Started, OperationStatus::Failed] {
        commit(
            h,
            StreamRef::operation(operation.id),
            DomainEvent::OperationFailed(OperationFailed {
                operation_id: operation.id,
                status,
                error: "a fixture".into(),
            }),
            vec![StateMutation::SetOperationStatus {
                operation_id: operation.id,
                status,
                error: Some("a fixture".into()),
            }],
        )
        .unwrap();
    }
    operation.id
}

fn taint_of(
    h: &Harness,
    task_id: TaskId,
    integration_id: ExtensionId,
    operation_id: OperationId,
    from_task_id: Option<TaskId>,
) -> TaskTaint {
    TaskTaint {
        task_id,
        kind: TaintKind::PrivateData,
        source: oath_core::task::TaintSource::Integration(integration_id),
        operation_id: Some(operation_id),
        from_task_id,
        tainted_at: h.now(),
    }
}

fn record_taint(h: &Harness, taint: &TaskTaint) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::task(taint.task_id),
        DomainEvent::TaskTainted(TaskTainted::from(taint)),
        vec![StateMutation::InsertTaskTaint(taint.clone())],
    )
}

// A taint is recorded with `task.tainted`, read back whole, once per task and
// kind, and never from its own task; one naming a read or an integration that
// is not recorded is refused.
#[test]
fn a_taint_is_recorded_once_per_task_and_kind_and_reads_back_whole() {
    let h = Harness::new();
    let b = h.bootstrap();
    let private = integration(&h, "notes", None);
    let call = read(&h, &b);
    let taint = taint_of(&h, b.task_id, private.id, call, None);
    record_taint(&h, &taint).unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        taint::get(&connection, b.task_id, TaintKind::PrivateData).unwrap(),
        Some(taint.clone())
    );
    assert_eq!(
        taint::for_task(&connection, b.task_id).unwrap(),
        vec![taint.clone()]
    );
    assert!(
        matches!(
            record_taint(&h, &taint),
            Err(StoreError::AlreadyExists { .. })
        ),
        "once per task and kind, never recorded again"
    );
    let mut own = taint.clone();
    own.from_task_id = Some(b.task_id);
    assert!(matches!(record_taint(&h, &own), Err(StoreError::Domain(_))));

    let other = another(&h, &b);
    let unrecorded = taint_of(&h, other.task_id, private.id, h.world.next_id(), None);
    assert!(record_taint(&h, &unrecorded).is_err(), "no such read");
    let nowhere = taint_of(&h, other.task_id, h.world.next_id(), call, None);
    assert!(record_taint(&h, &nowhere).is_err(), "no such integration");
    assert_eq!(
        taint::for_task(&connection, other.task_id).unwrap(),
        Vec::new(),
        "a refused taint records nothing"
    );
}

// A taint passed from another task names it, carrying the source and the read
// unchanged.
#[test]
fn a_taint_passed_on_names_the_task_it_passed_from_and_its_source() {
    let h = Harness::new();
    let parent = h.bootstrap();
    let child = another(&h, &parent);
    let private = integration(&h, "notes", None);
    let call = read(&h, &parent);
    record_taint(&h, &taint_of(&h, parent.task_id, private.id, call, None)).unwrap();
    let passed = taint_of(&h, child.task_id, private.id, call, Some(parent.task_id));
    record_taint(&h, &passed).unwrap();
    let stored = taint::get(
        &h.db.reader().unwrap(),
        child.task_id,
        TaintKind::PrivateData,
    )
    .unwrap()
    .unwrap();
    assert_eq!(stored, passed);
}

fn workspace(h: &Harness, parent: Option<&Workspace>) -> Workspace {
    let manifest = parent.map(|_| {
        h.artifacts
            .put(
                b"{\"files\":{}}",
                PutRequest::new(ArtifactKind::Blob, "application/json"),
            )
            .unwrap()
            .id
    });
    let workspace = Workspace {
        id: h.world.next_id(),
        backend: if parent.is_some() {
            WorkspaceBackendKind::Copy
        } else {
            WorkspaceBackendKind::HostDirectory
        },
        host_path: parent
            .is_none()
            .then(|| format!("/home/user/project-{}", h.world.next_id::<TaskId>())),
        base_ref: parent.map(|_| "blake3:00".to_owned()),
        base_manifest_artifact_id: manifest,
        parent_workspace_id: parent.map(|p| p.id),
        mode: if parent.is_some() {
            WorkspaceMode::SnapshotRo
        } else {
            WorkspaceMode::LiveRw
        },
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: h.now(),
        ended_at: None,
    };
    commit(
        h,
        StreamRef::workspace(workspace.id),
        DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
        vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
    )
    .unwrap();
    workspace
}

fn accept(h: &Harness, file: &InstructionFile) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::workspace(file.workspace_id),
        DomainEvent::WorkspaceInstructionAccepted(WorkspaceInstructionAccepted {
            workspace_id: file.workspace_id,
            path: file.path.clone(),
            digest: file.digest.clone(),
            accepted_by: file.accepted_by,
        }),
        vec![StateMutation::RecordInstructionFile(file.clone())],
    )
}

// A folder's instruction file is one record per path, read back whole, updated
// as it is read again and accepted; a person's acceptance names them; a view's,
// or one whose acceptance and time disagree, is refused.
#[test]
fn an_instruction_file_is_a_folders_one_per_path_its_acceptance_timed() {
    let h = Harness::new();
    let b = h.bootstrap();
    let folder = workspace(&h, None);
    let digest = |byte| ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap();
    let read = InstructionFile {
        workspace_id: folder.id,
        path: "AGENTS.md".into(),
        digest: digest(1),
        accepted: true,
        accepted_by: None,
        accepted_at: Some(h.now()),
        read_at: h.now(),
        read_artifact_id: None,
        accepted_artifact_id: None,
    };
    accept(&h, &read).unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        instruction::get(&connection, folder.id, "AGENTS.md").unwrap(),
        Some(read.clone())
    );
    // Read again changed while an agent could have written it: not
    // accepted, and then accepted by a person at its digest.
    let changed = InstructionFile {
        digest: digest(2),
        accepted: false,
        accepted_at: None,
        ..read.clone()
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::workspace(folder.id),
                h.now(),
                DomainEvent::WorkspaceInstructionAccepted(WorkspaceInstructionAccepted {
                    workspace_id: folder.id,
                    path: "AGENTS.md".into(),
                    digest: digest(1),
                    accepted_by: None,
                }),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::RecordInstructionFile(changed.clone())],
        )
        .unwrap();
    assert_eq!(
        instruction::get(&connection, folder.id, "AGENTS.md").unwrap(),
        Some(changed.clone())
    );
    let by_person = InstructionFile {
        accepted: true,
        accepted_by: Some(b.principal_id),
        accepted_at: Some(h.now()),
        ..changed
    };
    accept(&h, &by_person).unwrap();
    let nested = InstructionFile {
        path: "docs/AGENTS.md".into(),
        ..read.clone()
    };
    accept(&h, &nested).unwrap();
    assert_eq!(
        instruction::for_workspace(&connection, folder.id).unwrap(),
        vec![by_person, nested]
    );

    let view = workspace(&h, Some(&folder));
    // The store's own refusal, before the table's trigger would.
    assert!(matches!(
        accept(
            &h,
            &InstructionFile {
                workspace_id: view.id,
                ..read.clone()
            }
        ),
        Err(StoreError::Domain(_))
    ));
    for refused in [
        InstructionFile {
            workspace_id: view.id,
            ..read.clone()
        },
        InstructionFile {
            accepted_at: None,
            ..read.clone()
        },
        InstructionFile {
            path: ".oath/AGENTS.md".into(),
            ..read.clone()
        },
        InstructionFile {
            workspace_id: h.world.next_id(),
            ..read.clone()
        },
    ] {
        assert!(accept(&h, &refused).is_err(), "{refused:?}");
    }
    assert!(
        instruction::for_workspace(&connection, view.id)
            .unwrap()
            .is_empty()
    );
}

fn unit(
    _: oath_core::authority::EvidenceAuthority,
    _: &[oath_core::memory::MemoryEvidence],
    _: bool,
) -> UnitInterval {
    UnitInterval::new(0.5).unwrap()
}

// A session's deletion finds the new session-scoped tables, removing its tasks'
// taints and its editor's server's resources and prompts, and leaves another
// session's taint, a person's server's catalog and a folder's instruction files
// as they were.
#[test]
fn a_deleted_session_takes_its_taints_and_its_servers_items_and_nothing_else() {
    let h = Harness::new();
    let a = h.bootstrap();
    let b = another(&h, &a);
    let persons = integration(&h, "notes", None);
    let editors = integration(&h, "editor-fs", Some(&a));
    let resource = |extension_id, uri: &str| IntegrationResource {
        extension_id,
        uri: uri.into(),
        template: false,
        name: "r".into(),
        title: None,
        description: None,
        media_type: None,
        catalog_version: 1,
    };
    let prompt = |extension_id| IntegrationPrompt {
        extension_id,
        name: "p".into(),
        title: None,
        description: None,
        arguments: Vec::new(),
        catalog_version: 1,
    };
    for server in [&persons, &editors] {
        commit(
            &h,
            StreamRef::extension(server.id),
            DomainEvent::IntegrationCatalogUpdated(IntegrationCatalogUpdated {
                changed: Vec::new(),
                changed_unnamed: 0,
                extension_id: server.id,
                identity: server.identity.clone(),
                catalog_version: 1,
                listed: 0,
                added: 0,
                removed: 0,
                resources: 1,
                prompts: 1,
            }),
            vec![StateMutation::ReplaceIntegrationCatalog {
                extension_id: server.id,
                catalog_version: 1,
                protocol_version: None,
                server_description: None,
                tools: Vec::new(),
                resources: vec![resource(server.id, "file:///x")],
                prompts: vec![prompt(server.id)],
            }],
        )
        .unwrap();
    }
    let a_read = read(&h, &a);
    let b_read = read(&h, &b);
    record_taint(&h, &taint_of(&h, a.task_id, editors.id, a_read, None)).unwrap();
    record_taint(&h, &taint_of(&h, b.task_id, persons.id, b_read, None)).unwrap();
    let folder = workspace(&h, None);
    let file = InstructionFile {
        workspace_id: folder.id,
        path: "AGENTS.md".into(),
        digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![3; 32]).unwrap(),
        accepted: true,
        accepted_by: Some(a.principal_id),
        accepted_at: Some(h.now()),
        read_at: h.now(),
        read_artifact_id: None,
        accepted_artifact_id: None,
    };
    accept(&h, &file).unwrap();

    h.writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .unwrap();
    let connection = h.db.reader().unwrap();
    assert!(taint::for_task(&connection, a.task_id).unwrap().is_empty());
    assert_eq!(taint::for_task(&connection, b.task_id).unwrap().len(), 1);
    let count = |table: &str| -> i64 {
        connection
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE extension_id = ?1"),
                [editors.id.to_string()],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(count("integration_resources"), 0);
    assert_eq!(count("integration_prompts"), 0);
    assert_eq!(
        extension::resources(&connection, persons.id).unwrap().len(),
        1
    );
    assert_eq!(
        extension::prompts(&connection, persons.id).unwrap().len(),
        1
    );
    assert_eq!(
        instruction::get(&connection, folder.id, "AGENTS.md").unwrap(),
        Some(file),
        "a folder's, not the session's"
    );
}
