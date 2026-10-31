//! Packages a person added for a folder's kernels.
//!
//! A record is a folder's, a root workspace's; each act replaces the
//! folder's last, naming it, and the store refuses one that names a record
//! no longer current; its event declares the lock's artifact; and a record
//! reads back exactly as written, history and all.

use crate::common;

use common::Harness;
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::event::{
    DomainEvent, KernelEnvironmentRecorded, NewEvent, StreamRef, WorkspaceCreated,
};
use oath_core::ids::{ArtifactId, KernelEnvironmentId, PrincipalId};
use oath_core::kernel_environment::KernelEnvironment;
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::kernel_environment;
use oath_store::{StateMutation, StoreError};

fn workspace(h: &Harness, parent: Option<&Workspace>) -> Workspace {
    let workspace = Workspace {
        id: h.world.next_id(),
        backend: if parent.is_some() {
            WorkspaceBackendKind::Copy
        } else {
            WorkspaceBackendKind::HostDirectory
        },
        host_path: parent
            .is_none()
            .then(|| format!("/home/user/project-{}", h.world.next_id::<ArtifactId>())),
        base_ref: parent.map(|_| "blake3:00".to_owned()),
        base_manifest_artifact_id: parent.map(|_| lock(h, "{\"files\":{}}")),
        parent_workspace_id: parent.map(|p| p.id),
        mode: if parent.is_some() {
            WorkspaceMode::OverlayRw
        } else {
            WorkspaceMode::LiveRw
        },
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: h.now(),
        ended_at: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::workspace(workspace.id),
                h.now(),
                DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
        )
        .unwrap();
    workspace
}

fn lock(h: &Harness, text: &str) -> ArtifactId {
    h.artifacts
        .put(
            text.as_bytes(),
            PutRequest::new(ArtifactKind::Blob, "text/plain"),
        )
        .unwrap()
        .id
}

fn record(
    h: &Harness,
    by: PrincipalId,
    root: &Workspace,
    requirements: &[&str],
    replaces: Option<KernelEnvironmentId>,
) -> KernelEnvironment {
    let some = !requirements.is_empty();
    KernelEnvironment {
        id: h.world.next_id(),
        workspace_id: root.id,
        requirements: requirements.iter().map(|r| (*r).to_owned()).collect(),
        lock_artifact_id: some.then(|| lock(h, &requirements.join("\n"))),
        digest: some.then(|| ContentDigest::new(DigestAlgorithm::Blake3, vec![9; 32]).unwrap()),
        runtime_version: "3.13.15".into(),
        replaces,
        recorded_by: by,
        recorded_at: h.now(),
        replaced_at: None,
    }
}

fn commit(h: &Harness, environment: &KernelEnvironment) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::workspace(environment.workspace_id),
                h.now(),
                DomainEvent::KernelEnvironmentRecorded(KernelEnvironmentRecorded::from(
                    environment,
                )),
            )
            .principal(environment.recorded_by)
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::RecordKernelEnvironment(Box::new(
                environment.clone(),
            ))],
        )
        .map(|_| ())
}

// A folder's environment is recorded with the requirements as the person gave
// them, the lock's artifact, the digest, who and when, and each act replaces
// the folder's last, which keeps its history.
#[test]
fn a_folders_environment_round_trips_and_each_act_replaces_the_last() {
    let h = Harness::new();
    let b = h.bootstrap();
    let root = workspace(&h, None);
    let first = record(
        &h,
        b.principal_id,
        &root,
        &["numpy==2.1.3", "pandas[excel]"],
        None,
    );
    commit(&h, &first).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        kernel_environment::current(&reader, root.id).unwrap(),
        Some(first.clone())
    );
    drop(reader);

    let second = record(&h, b.principal_id, &root, &["numpy==2.1.3"], Some(first.id));
    commit(&h, &second).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        kernel_environment::current(&reader, root.id).unwrap(),
        Some(second.clone())
    );
    let history = kernel_environment::history(&reader, root.id).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].id, first.id);
    assert!(history[0].replaced_at.is_some(), "the first is replaced");
    assert_eq!(history[1], second);
    assert_eq!(
        kernel_environment::list_current(&reader).unwrap(),
        vec![second.clone()]
    );
    drop(reader);

    // Removing every package records none, with no lock and no digest.
    let none = record(&h, b.principal_id, &root, &[], Some(second.id));
    commit(&h, &none).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        kernel_environment::current(&reader, root.id).unwrap(),
        Some(none)
    );
    assert!(
        kernel_environment::list_current(&reader)
            .unwrap()
            .is_empty()
    );
}

// Two acts at once read the same current record; the store lets one take its
// place and refuses the other, so neither's packages are lost in silence.
#[test]
fn a_record_that_names_a_replaced_one_is_refused_so_two_acts_cannot_both_win() {
    let h = Harness::new();
    let b = h.bootstrap();
    let root = workspace(&h, None);
    let first = record(&h, b.principal_id, &root, &["numpy"], None);
    commit(&h, &first).unwrap();
    let ours = record(&h, b.principal_id, &root, &["numpy", "six"], Some(first.id));
    let theirs = record(
        &h,
        b.principal_id,
        &root,
        &["numpy", "attrs"],
        Some(first.id),
    );
    commit(&h, &ours).unwrap();
    assert!(matches!(
        commit(&h, &theirs),
        Err(StoreError::InvalidTransition { .. })
    ));
    // Nor may a record claim to be a folder's first when it has one.
    let fresh = record(&h, b.principal_id, &root, &["attrs"], None);
    assert!(matches!(
        commit(&h, &fresh),
        Err(StoreError::InvalidTransition { .. })
    ));
    let reader = h.db.reader().unwrap();
    assert_eq!(
        kernel_environment::current(&reader, root.id).unwrap(),
        Some(ours)
    );
}

// An environment is a folder's, and a folder is a root; a view's is refused, as
// is a record of the wrong shape.
#[test]
fn an_environment_is_a_roots_and_never_a_views_or_malformed() {
    let h = Harness::new();
    let b = h.bootstrap();
    let root = workspace(&h, None);
    let view = workspace(&h, Some(&root));
    let on_view = record(&h, b.principal_id, &view, &["numpy"], None);
    assert!(matches!(commit(&h, &on_view), Err(StoreError::Domain(_))));
    let mut no_digest = record(&h, b.principal_id, &root, &["numpy"], None);
    no_digest.digest = None;
    assert!(commit(&h, &no_digest).is_err());
    let mut a_url = record(&h, b.principal_id, &root, &["numpy"], None);
    a_url.requirements = vec!["x @ https://example.com/x.whl".into()];
    assert!(commit(&h, &a_url).is_err());
    let reader = h.db.reader().unwrap();
    assert_eq!(kernel_environment::current(&reader, root.id).unwrap(), None);
}

// The event declares the lock's artifact, so the lock is retained by reference
// and a lock naming nothing is refused.
#[test]
fn the_event_declares_the_locks_artifact() {
    let h = Harness::new();
    let b = h.bootstrap();
    let root = workspace(&h, None);
    let environment = record(&h, b.principal_id, &root, &["numpy"], None);
    let event =
        DomainEvent::KernelEnvironmentRecorded(KernelEnvironmentRecorded::from(&environment));
    assert_eq!(
        event.referenced_artifacts(),
        vec![environment.lock_artifact_id.unwrap()]
    );
    let mut dangling = record(&h, b.principal_id, &root, &["numpy"], None);
    dangling.lock_artifact_id = Some(h.world.next_id());
    assert!(commit(&h, &dangling).is_err(), "a lock that is not stored");
}
