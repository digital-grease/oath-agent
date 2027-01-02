//! The Python kernel store.
//!
//! A kernel is recorded once it announced itself and ends once; a session runs
//! at most one; a snapshot keeps every name it saved and skipped, in order;
//! the latest save of a session is the one a restore reads, and a kernel is
//! restored only from its own session's save; and a person's discard sets a
//! session's saves aside without deleting any.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::event::{
    DomainEvent, KernelEnded, KernelNamespaceDiscarded, KernelRestored, KernelSnapshotCreated,
    KernelStarted, NewEvent, ProcessStarted, StreamRef,
};
use oath_core::ids::{ArtifactId, KernelId, WorkspaceId};
use oath_core::kernel::{
    KernelEndReason, KernelSnapshot, KernelStatus, PythonKernel, SkipReason, SkippedVariable,
};
use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::sandbox::{
    MountAccess, MountSource, NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind,
    SandboxMount, SandboxSpec, SandboxStatus,
};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::kernel;
use oath_store::{StateMutation, StoreError};

fn commit(
    h: &Harness,
    b: &Bootstrap,
    payload: DomainEvent,
    mutations: Vec<StateMutation>,
) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(StreamRef::session(b.session_id), h.now(), payload)
                .id(h.world.next_id())
                .build(),
            mutations,
        )
        .map(|_| ())
}

/// A registered process for a kernel to run as.
fn process(h: &Harness, b: &Bootstrap) -> Process {
    let sandbox = Sandbox {
        id: h.world.next_id(),
        backend: SandboxBackendKind::Bubblewrap,
        workspace_id: Some(h.world.next_id::<WorkspaceId>()),
        task_id: Some(b.task_id),
        spec_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![3; 32]).unwrap(),
        spec: SandboxSpec {
            given: None,
            shared_loopback: false,
            landlock: None,
            secrets: Vec::new(),
            mounts: vec![SandboxMount {
                target: "/opt/oath/python".into(),
                source: MountSource::PythonRuntime,
                host_path: None,
                access: MountAccess::ReadOnly,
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
        },
        status: SandboxStatus::Active,
        created_at: h.now(),
        ended_at: None,
        plugin_instance_id: None,
    };
    let process = Process {
        by_person: false,
        applied_syscall_filter: None,
        limit_reached: None,
        id: h.world.next_id(),
        owner_agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        workspace_id: sandbox.workspace_id,
        plugin_instance_id: None,
        sandbox_id: sandbox.id,
        operation_id: None,
        command: CommandLine {
            program: "/opt/oath/python/bin/python3".into(),
            args: vec!["-m".into(), "oath_kernel".into()],
        },
        lifecycle_class: ProcessLifecycleClass::Attached,
        supervisor_backend: None,
        supervisor_identity: None,
        status: ProcessStatus::Running,
        started_at: h.now(),
        ended_at: None,
        stdout_artifact_id: None,
        stderr_artifact_id: None,
        exit_code: None,
    };
    h.writer
        .commit(
            NewEvent::builder(StreamRef::task(b.task_id), h.now(), {
                DomainEvent::ProcessStarted(ProcessStarted {
                    applied_syscall_filter: None,
                    process_id: process.id,
                    sandbox_id: sandbox.id,
                    backend: sandbox.backend,
                    spec_digest: sandbox.spec_digest.clone(),
                    command: process.command.clone(),
                    lifecycle_class: process.lifecycle_class,
                    operation_id: None,
                })
            })
            .id(h.world.next_id())
            .build(),
            vec![
                StateMutation::InsertSandbox(Box::new(sandbox)),
                StateMutation::InsertProcess(Box::new(process.clone())),
            ],
        )
        .unwrap();
    process
}

fn kernel_for(h: &Harness, b: &Bootstrap) -> PythonKernel {
    let process = process(h, b);
    PythonKernel {
        id: h.world.next_id(),
        session_id: b.session_id,
        agent_id: b.agent_id,
        workspace_id: process.workspace_id.expect("an agent's process"),
        process_id: process.id,
        runtime_id: "blake3:runtime".into(),
        runtime_version: "3.13.7".into(),
        package_fingerprint: "blake3:packages".into(),
        protocol_version: "1.0".into(),
        restored_from_snapshot_id: None,
        status: KernelStatus::Running,
        started_at: h.now(),
        ended_at: None,
        end_reason: None,
    }
}

fn start(h: &Harness, b: &Bootstrap, k: &PythonKernel) -> Result<(), StoreError> {
    commit(
        h,
        b,
        DomainEvent::KernelStarted(KernelStarted::from(k)),
        vec![StateMutation::InsertKernel(Box::new(k.clone()))],
    )
}

fn end(
    h: &Harness,
    b: &Bootstrap,
    id: KernelId,
    reason: KernelEndReason,
) -> Result<(), StoreError> {
    commit(
        h,
        b,
        DomainEvent::KernelEnded(KernelEnded::new(id, reason)),
        vec![StateMutation::EndKernel {
            kernel_id: id,
            reason,
        }],
    )
}

fn blob(h: &Harness) -> ArtifactId {
    h.artifacts
        .put(
            br#"{"format":"oath.kernel.snapshot/1","variables":{}}"#,
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .unwrap()
        .id
}

fn snapshot(h: &Harness, b: &Bootstrap, k: &PythonKernel, saved: &[&str]) -> KernelSnapshot {
    KernelSnapshot {
        id: h.world.next_id(),
        kernel_id: k.id,
        session_id: b.session_id,
        artifact_id: blob(h),
        variables: saved.iter().map(|s| (*s).to_owned()).collect(),
        skipped: vec![SkippedVariable {
            name: "sock".into(),
            type_name: "socket".into(),
            reason: SkipReason::NotDurable,
        }],
        runtime_version: k.runtime_version.clone(),
        package_fingerprint: k.package_fingerprint.clone(),
        created_at: h.now(),
    }
}

fn save(h: &Harness, b: &Bootstrap, s: &KernelSnapshot) -> Result<(), StoreError> {
    commit(
        h,
        b,
        DomainEvent::KernelSnapshotCreated(KernelSnapshotCreated::from(s)),
        vec![StateMutation::InsertKernelSnapshot(Box::new(s.clone()))],
    )
}

#[test]
fn a_kernel_round_trips_and_a_session_runs_one_at_a_time() {
    // One running kernel per session, which the store enforces.
    let h = Harness::new();
    let b = h.bootstrap();
    let first = kernel_for(&h, &b);
    start(&h, &b, &first).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(kernel::get(&reader, first.id).unwrap().unwrap(), first);
    assert_eq!(
        kernel::running_for_session(&reader, b.session_id).unwrap(),
        Some(first.clone())
    );
    drop(reader);

    let second = kernel_for(&h, &b);
    assert!(matches!(
        start(&h, &b, &second).unwrap_err(),
        StoreError::AlreadyExists { .. }
    ));

    end(&h, &b, first.id, KernelEndReason::Crashed).unwrap();
    start(&h, &b, &second).unwrap();
    let ended = kernel::get(&h.db.reader().unwrap(), first.id)
        .unwrap()
        .unwrap();
    assert_eq!(ended.status, KernelStatus::Ended);
    assert_eq!(ended.end_reason, Some(KernelEndReason::Crashed));
    assert!(ended.ended_at.is_some());
    assert_eq!(
        kernel::list_running(&h.db.reader().unwrap()).unwrap(),
        vec![second]
    );
}

#[test]
fn a_kernel_ends_once() {
    let h = Harness::new();
    let b = h.bootstrap();
    let k = kernel_for(&h, &b);
    start(&h, &b, &k).unwrap();
    end(&h, &b, k.id, KernelEndReason::Shutdown).unwrap();
    assert!(matches!(
        end(&h, &b, k.id, KernelEndReason::HostLost).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
    assert!(matches!(
        end(&h, &b, h.world.next_id(), KernelEndReason::Shutdown).unwrap_err(),
        StoreError::NotFound { .. }
    ));
    // A record that ended without a reason never reaches the table.
    let mut contradictory = kernel_for(&h, &b);
    contradictory.status = KernelStatus::Ended;
    assert!(start(&h, &b, &contradictory).is_err());
}

#[test]
fn a_snapshot_keeps_every_name_in_order_and_the_latest_is_found() {
    // What a save held and left out is never hidden.
    let h = Harness::new();
    let b = h.bootstrap();
    let k = kernel_for(&h, &b);
    start(&h, &b, &k).unwrap();
    let older = snapshot(&h, &b, &k, &["a", "b"]);
    save(&h, &b, &older).unwrap();
    let newer = snapshot(&h, &b, &k, &["z", "a", "m"]);
    save(&h, &b, &newer).unwrap();

    let reader = h.db.reader().unwrap();
    assert_eq!(
        kernel::get_snapshot(&reader, older.id).unwrap().unwrap(),
        older
    );
    let latest = kernel::latest_snapshot_for_session(&reader, b.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(latest, newer);
    assert_eq!(latest.variables, ["z", "a", "m"], "in the order saved");
    drop(reader);

    // A save never names a restore's reason.
    let mut wrong = snapshot(&h, &b, &k, &["x"]);
    wrong.skipped[0].reason = SkipReason::HandleInvalid;
    assert!(save(&h, &b, &wrong).is_err());
}

#[test]
fn a_kernel_is_restored_once_and_only_from_its_own_sessions_save() {
    let h = Harness::new();
    let b = h.bootstrap();
    let first = kernel_for(&h, &b);
    start(&h, &b, &first).unwrap();
    let saved = snapshot(&h, &b, &first, &["x"]);
    save(&h, &b, &saved).unwrap();
    end(&h, &b, first.id, KernelEndReason::Restarted).unwrap();

    let second = kernel_for(&h, &b);
    start(&h, &b, &second).unwrap();
    let restore = |kernel_id, snapshot_id| {
        commit(
            &h,
            &b,
            DomainEvent::KernelRestored(KernelRestored::new(
                kernel_id,
                snapshot_id,
                &["x".to_owned()],
                &[],
            )),
            vec![StateMutation::RestoreKernel {
                kernel_id,
                snapshot_id,
            }],
        )
    };
    restore(second.id, saved.id).unwrap();
    assert_eq!(
        kernel::get(&h.db.reader().unwrap(), second.id)
            .unwrap()
            .unwrap()
            .restored_from_snapshot_id,
        Some(saved.id)
    );
    assert!(matches!(
        restore(second.id, saved.id).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));

    // Another session's kernel cannot be restored from this session's save.
    let other_session: oath_core::ids::SessionId = h.world.next_id();
    let now = h.now();
    commit(
        &h,
        &b,
        DomainEvent::SessionCreated(oath_core::event::SessionCreated {
            session_id: other_session,
            principal_id: b.principal_id,
            parent_session_id: None,
            fork_cursor: None,
        }),
        vec![StateMutation::InsertSession(Box::new(
            oath_core::session::Session {
                archived_from: None,
                id: other_session,
                principal_id: b.principal_id,
                root_agent_id: None,
                status: oath_core::session::SessionStatus::Created,
                lifecycle: oath_core::session::SessionLifecycle::HostOwned,
                parent_session_id: None,
                fork_cursor: None,
                current_task_id: None,
                active_worker_id: None,
                created_at: now,
                updated_at: now,
                version: 1,
                route_pin: None,
                reasoning: None,
                speed: None,
                title: None,
            },
        ))],
    )
    .unwrap();
    let mut stranger = kernel_for(&h, &b);
    stranger.session_id = other_session;
    start(&h, &b, &stranger).unwrap();
    assert!(matches!(
        restore(stranger.id, saved.id).unwrap_err(),
        StoreError::Domain(_)
    ));
}

#[test]
fn a_kernel_ends_requested_and_a_discard_sets_saves_aside_keeping_them() {
    // Migration 0034: a person's restart ends a kernel `REQUESTED`; a clean one
    // names the session's latest save, which stays stored with every save
    // before it; the same save is set aside once; and a save of another session
    // is never named.
    let h = Harness::new();
    let b = h.bootstrap();
    let k = kernel_for(&h, &b);
    start(&h, &b, &k).unwrap();
    let older = snapshot(&h, &b, &k, &["a"]);
    save(&h, &b, &older).unwrap();
    let latest = snapshot(&h, &b, &k, &["a", "b"]);
    save(&h, &b, &latest).unwrap();
    commit(
        &h,
        &b,
        DomainEvent::KernelEnded(KernelEnded::requested(k.id, b.principal_id)),
        vec![StateMutation::EndKernel {
            kernel_id: k.id,
            reason: KernelEndReason::Requested,
        }],
    )
    .unwrap();
    assert_eq!(
        kernel::get(&h.db.reader().unwrap(), k.id)
            .unwrap()
            .unwrap()
            .end_reason,
        Some(KernelEndReason::Requested)
    );

    let discard = |snapshot_id| {
        commit(
            &h,
            &b,
            DomainEvent::KernelNamespaceDiscarded(KernelNamespaceDiscarded {
                session_id: b.session_id,
                snapshot_id,
                discarded_by: b.principal_id,
            }),
            vec![StateMutation::DiscardKernelNamespace {
                session_id: b.session_id,
                snapshot_id,
                discarded_by: b.principal_id,
            }],
        )
    };
    assert_eq!(
        kernel::latest_discard_for_session(&h.db.reader().unwrap(), b.session_id).unwrap(),
        None
    );
    discard(latest.id).unwrap();
    let reader = h.db.reader().unwrap();
    let recorded = kernel::latest_discard_for_session(&reader, b.session_id)
        .unwrap()
        .expect("the discard is recorded");
    assert_eq!(recorded.snapshot_id, latest.id);
    assert_eq!(recorded.discarded_by, b.principal_id);
    assert_eq!(
        kernel::get_snapshot(&reader, older.id).unwrap(),
        Some(older.clone()),
        "nothing is deleted"
    );
    assert_eq!(
        kernel::latest_snapshot_for_session(&reader, b.session_id).unwrap(),
        Some(latest.clone())
    );
    drop(reader);
    assert!(matches!(
        discard(latest.id).unwrap_err(),
        StoreError::AlreadyExists { .. }
    ));
    assert!(matches!(
        discard(h.world.next_id()).unwrap_err(),
        StoreError::NotFound { .. }
    ));

    // Another session's save is not this session's to set aside.
    let other_session: oath_core::ids::SessionId = h.world.next_id();
    let now = h.now();
    commit(
        &h,
        &b,
        DomainEvent::SessionCreated(oath_core::event::SessionCreated {
            session_id: other_session,
            principal_id: b.principal_id,
            parent_session_id: None,
            fork_cursor: None,
        }),
        vec![StateMutation::InsertSession(Box::new(
            oath_core::session::Session {
                archived_from: None,
                id: other_session,
                principal_id: b.principal_id,
                root_agent_id: None,
                status: oath_core::session::SessionStatus::Created,
                lifecycle: oath_core::session::SessionLifecycle::HostOwned,
                parent_session_id: None,
                fork_cursor: None,
                current_task_id: None,
                active_worker_id: None,
                created_at: now,
                updated_at: now,
                version: 1,
                route_pin: None,
                reasoning: None,
                speed: None,
                title: None,
            },
        ))],
    )
    .unwrap();
    let foreign = commit(
        &h,
        &b,
        DomainEvent::KernelNamespaceDiscarded(KernelNamespaceDiscarded {
            session_id: other_session,
            snapshot_id: older.id,
            discarded_by: b.principal_id,
        }),
        vec![StateMutation::DiscardKernelNamespace {
            session_id: other_session,
            snapshot_id: older.id,
            discarded_by: b.principal_id,
        }],
    );
    assert!(matches!(foreign.unwrap_err(), StoreError::Domain(_)));
}

#[test]
fn the_latest_save_rule_restores_nothing_set_aside_and_a_later_save_again() {
    // The next kernel restores nothing saved at or before a discard; the saves
    // stay; a save made after the discard is restored again; and what a clean
    // restart names is the latest save whether or not it was set aside, so a
    // second discard with nothing saved since is refused as one already made.
    let h = Harness::new();
    let b = h.bootstrap();
    let k = kernel_for(&h, &b);
    start(&h, &b, &k).unwrap();
    let discard = |snapshot_id| {
        commit(
            &h,
            &b,
            DomainEvent::KernelNamespaceDiscarded(KernelNamespaceDiscarded {
                session_id: b.session_id,
                snapshot_id,
                discarded_by: b.principal_id,
            }),
            vec![StateMutation::DiscardKernelNamespace {
                session_id: b.session_id,
                snapshot_id,
                discarded_by: b.principal_id,
            }],
        )
    };
    let starting = || kernel::starting_snapshot_for_session(&h.db.reader().unwrap(), b.session_id);
    let last = || kernel::last_save_for_session(&h.db.reader().unwrap(), b.session_id);

    let first = snapshot(&h, &b, &k, &["a"]);
    save(&h, &b, &first).unwrap();
    let second = snapshot(&h, &b, &k, &["a", "b"]);
    save(&h, &b, &second).unwrap();
    assert_eq!(starting().unwrap(), Some(second.clone()));

    discard(second.id).unwrap();
    assert_eq!(starting().unwrap(), None, "the latest save is set aside");
    assert_eq!(
        last().unwrap(),
        Some(second.clone()),
        "and stays the latest save a clean restart would name"
    );
    for kept in [&first, &second] {
        assert_eq!(
            kernel::get_snapshot(&h.db.reader().unwrap(), kept.id).unwrap(),
            Some(kept.clone()),
            "nothing is deleted"
        );
    }
    assert!(matches!(
        discard(last().unwrap().unwrap().id).unwrap_err(),
        StoreError::AlreadyExists { .. }
    ));

    let third = snapshot(&h, &b, &k, &["c"]);
    save(&h, &b, &third).unwrap();
    assert_eq!(
        starting().unwrap(),
        Some(third.clone()),
        "a save after the discard is restored again"
    );
    discard(third.id).unwrap();
    assert_eq!(starting().unwrap(), None);
    // A discard naming an older save, which the store admits, undoes none
    // made before it, and sets nothing saved after it aside.
    discard(first.id).unwrap();
    assert_eq!(starting().unwrap(), None, "the third stays set aside");
    let fourth = snapshot(&h, &b, &k, &["d"]);
    save(&h, &b, &fourth).unwrap();
    assert_eq!(starting().unwrap(), Some(fourth));
}
