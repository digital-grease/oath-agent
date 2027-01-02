//! The sandbox and process stores (migration 0008).
//!
//! A process and its sandbox are registered together by `process.started` and
//! closed together by `process.ended`. The refusals are the tests that matter:
//! a process ended twice, an end that is not terminal, an exit code on a
//! process that did not exit. Each would let the record claim something about
//! a process that did not happen.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::event::{DomainEvent, NewEvent, ProcessEnded, ProcessStarted, StreamRef};
use oath_core::ids::{ProcessId, SandboxId, WorkspaceId};
use oath_core::process::{
    CommandLine, LimitReached, Process, ProcessLifecycleClass, ProcessStatus,
};
use oath_core::sandbox::{
    MountAccess, MountSource, NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind,
    SandboxMount, SandboxSpec, SandboxStatus, SecretForm, SecretReference, SyscallFilter,
    SyscallFilterName,
};
use oath_store::repository::process::{self as process_repo, ProcessEnd};
use oath_store::repository::sandbox as sandbox_repo;
use oath_store::{StateMutation, StoreError};

fn spec() -> SandboxSpec {
    SandboxSpec {
        given: None,
        shared_loopback: false,
        landlock: None,
        secrets: Vec::new(),
        mounts: vec![SandboxMount {
            target: "/workspace".into(),
            source: MountSource::Workspace,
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
        environment: vec!["PATH".into(), "LANG".into(), "HOME".into()],
        syscall_filter: Some(SyscallFilter {
            name: SyscallFilterName::Default,
            version: 1,
        }),
        path: Vec::new(),
        browser: None,
    }
}

fn registered(h: &Harness, b: &Bootstrap) -> (Sandbox, Process) {
    let sandbox = Sandbox {
        id: h.world.next_id(),
        backend: SandboxBackendKind::Bubblewrap,
        workspace_id: Some(h.world.next_id::<WorkspaceId>()),
        task_id: Some(b.task_id),
        spec_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![3; 32]).unwrap(),
        spec: spec(),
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
        sandbox_id: sandbox.id,
        operation_id: None,
        command: CommandLine {
            program: "true".into(),
            args: Vec::new(),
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
        plugin_instance_id: None,
    };
    (sandbox, process)
}

fn start(
    h: &Harness,
    b: &Bootstrap,
    sandbox: &Sandbox,
    process: &Process,
) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::task(b.task_id),
                h.now(),
                DomainEvent::ProcessStarted(ProcessStarted {
                    applied_syscall_filter: process.applied_syscall_filter,
                    process_id: process.id,
                    sandbox_id: sandbox.id,
                    backend: sandbox.backend,
                    spec_digest: sandbox.spec_digest.clone(),
                    command: process.command.clone(),
                    lifecycle_class: process.lifecycle_class,
                    operation_id: process.operation_id,
                }),
            )
            .id(h.world.next_id())
            .build(),
            vec![
                StateMutation::InsertSandbox(Box::new(sandbox.clone())),
                StateMutation::InsertProcess(Box::new(process.clone())),
            ],
        )
        .map(|_| ())
}

fn end(
    h: &Harness,
    b: &Bootstrap,
    process_id: ProcessId,
    end: ProcessEnd,
) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::task(b.task_id),
                h.now(),
                DomainEvent::ProcessEnded(ProcessEnded {
                    by_person: false,
                    limit_reached: end.limit_reached,
                    process_id,
                    status: end.status,
                    exit_code: end.exit_code,
                    stdout_artifact_id: end.stdout_artifact_id,
                    stderr_artifact_id: end.stderr_artifact_id,
                }),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::EndProcess { process_id, end }],
        )
        .map(|_| ())
}

fn event_count(h: &Harness) -> i64 {
    h.db.reader()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .unwrap()
}

const EXITED_ZERO: ProcessEnd = ProcessEnd {
    by_person: false,
    limit_reached: None,
    status: ProcessStatus::Exited,
    exit_code: Some(0),
    stdout_artifact_id: None,
    stderr_artifact_id: None,
};

#[test]
fn a_process_and_its_sandbox_round_trip_through_storage() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();

    let reader = h.db.reader().unwrap();
    assert_eq!(
        sandbox_repo::get(&reader, sandbox.id).unwrap(),
        Some(sandbox.clone())
    );
    assert_eq!(
        process_repo::get(&reader, process.id).unwrap(),
        Some(process.clone())
    );
    assert_eq!(
        process_repo::list_for_task(&reader, b.task_id).unwrap(),
        vec![process]
    );
    assert_eq!(
        sandbox_repo::list_for_task(&reader, b.task_id).unwrap(),
        vec![sandbox]
    );
}

#[test]
fn ending_a_process_ends_its_sandbox_in_the_same_commit() {
    // One sandbox confines one process, so their ends coincide.
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();
    end(&h, &b, process.id, EXITED_ZERO).unwrap();

    let reader = h.db.reader().unwrap();
    let stored = process_repo::get(&reader, process.id).unwrap().unwrap();
    assert_eq!(stored.status, ProcessStatus::Exited);
    assert_eq!(stored.exit_code, Some(0));
    assert!(stored.ended_at.is_some());
    let stored_sandbox = sandbox_repo::get(&reader, sandbox.id).unwrap().unwrap();
    assert_eq!(stored_sandbox.status, SandboxStatus::Ended);
    assert_eq!(stored_sandbox.ended_at, stored.ended_at);
}

#[test]
fn a_process_cannot_end_twice_and_the_refused_event_is_not_recorded() {
    // A second end would overwrite how and when the first said it ended.
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();
    end(&h, &b, process.id, EXITED_ZERO).unwrap();
    let before = event_count(&h);

    let again = end(
        &h,
        &b,
        process.id,
        ProcessEnd {
            by_person: false,
            limit_reached: None,
            status: ProcessStatus::Cancelled,
            exit_code: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        },
    );
    assert!(
        matches!(again, Err(StoreError::InvalidTransition { .. })),
        "{again:?}"
    );
    assert_eq!(
        event_count(&h),
        before,
        "the refused event went down with it"
    );
    let stored = process_repo::get(&h.db.reader().unwrap(), process.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, ProcessStatus::Exited);
}

#[test]
fn an_end_that_is_not_terminal_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();
    let refused = end(
        &h,
        &b,
        process.id,
        ProcessEnd {
            by_person: false,
            limit_reached: None,
            status: ProcessStatus::Waiting,
            exit_code: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        },
    );
    assert!(
        matches!(refused, Err(StoreError::InvalidTransition { .. })),
        "{refused:?}"
    );
}

#[test]
fn an_exit_code_belongs_only_to_a_process_that_exited() {
    // A cancelled process was ended by the supervisor, and an exit code on it
    // would say it finished on its own.
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();
    let refused = end(
        &h,
        &b,
        process.id,
        ProcessEnd {
            by_person: false,
            limit_reached: None,
            status: ProcessStatus::Cancelled,
            exit_code: Some(0),
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        },
    );
    assert!(refused.is_err());
    let stored = process_repo::get(&h.db.reader().unwrap(), process.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, ProcessStatus::Running);
}

#[test]
fn a_process_names_a_sandbox_that_exists() {
    // A registered process is run inside a sandbox. Registering one against a
    // sandbox nobody recorded is refused, event and all.
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, mut process) = registered(&h, &b);
    process.sandbox_id = h.world.next_id::<SandboxId>();
    let before = event_count(&h);
    let refused = h.writer.commit(
        NewEvent::builder(
            StreamRef::task(b.task_id),
            h.now(),
            DomainEvent::ProcessStarted(ProcessStarted {
                applied_syscall_filter: None,
                process_id: process.id,
                sandbox_id: process.sandbox_id,
                backend: sandbox.backend,
                spec_digest: sandbox.spec_digest.clone(),
                command: process.command.clone(),
                lifecycle_class: process.lifecycle_class,
                operation_id: None,
            }),
        )
        .id(h.world.next_id())
        .build(),
        vec![StateMutation::InsertProcess(Box::new(process))],
    );
    assert!(
        matches!(refused, Err(StoreError::MissingReference { .. })),
        "{refused:?}"
    );
    assert_eq!(event_count(&h), before);
}

/// Replace a stored sandbox's spec with `text`, as a row an older build
/// wrote, or a damaged one, would hold.
fn store_spec_text(h: &Harness, sandbox_id: SandboxId, text: &str) {
    let raw = rusqlite::Connection::open(h.db.path()).unwrap();
    assert_eq!(
        raw.execute(
            "UPDATE sandboxes SET spec = ?1 WHERE id = ?2",
            rusqlite::params![text, sandbox_id.to_string()],
        )
        .unwrap(),
        1
    );
}

#[test]
fn a_spec_recorded_before_the_syscall_filter_was_named_reads_back_with_its_own_digest() {
    // A spec stored before specs named a syscall filter names none. It still
    // decodes, with none, which is what its process ran with, and it serializes
    // to the bytes it was stored as, so the digest recorded beside it is still
    // the digest of the spec read back: the field changes no recorded spec's
    // digest.
    let h = Harness::new();
    let b = h.bootstrap();
    let (mut sandbox, process) = registered(&h, &b);
    let recorded = concat!(
        r#"{"mounts":[{"target":"/workspace","source":"WORKSPACE","access":"READ_ONLY"}],"#,
        r#""network":"OFF","#,
        r#""limits":{"max_processes":256,"max_open_files":1024,"#,
        r#""max_file_size_bytes":1073741824,"core_dump_bytes":0},"#,
        r#""environment":["PATH","LANG","HOME"]}"#
    );
    sandbox.spec_digest = oath_store::artifact::content_digest(recorded.as_bytes());
    start(&h, &b, &sandbox, &process).unwrap();
    store_spec_text(&h, sandbox.id, recorded);

    let read = sandbox_repo::get(&h.db.reader().unwrap(), sandbox.id)
        .unwrap()
        .unwrap();
    assert_eq!(read.spec.syscall_filter, None);
    assert_eq!(read.spec.canonical_bytes(), recorded.as_bytes());
    assert_eq!(
        oath_store::artifact::content_digest(&read.spec.canonical_bytes()),
        read.spec_digest
    );
}

#[test]
fn a_spec_naming_a_syscall_filter_round_trips_and_its_digest_covers_it() {
    // The digest is over the spec's canonical bytes, which now carry the
    // filter's name and version.
    let h = Harness::new();
    let b = h.bootstrap();
    let (mut sandbox, process) = registered(&h, &b);
    sandbox.spec_digest = oath_store::artifact::content_digest(&sandbox.spec.canonical_bytes());
    start(&h, &b, &sandbox, &process).unwrap();
    let read = sandbox_repo::get(&h.db.reader().unwrap(), sandbox.id)
        .unwrap()
        .unwrap();
    assert_eq!(read, sandbox);
    let mut unnamed = sandbox.spec.clone();
    unnamed.syscall_filter = None;
    assert_ne!(
        oath_store::artifact::content_digest(&unnamed.canonical_bytes()),
        read.spec_digest
    );
}

#[test]
fn a_stored_spec_naming_a_syscall_filter_outside_the_vocabulary_is_a_corrupt_row() {
    // The name is closed, so a row naming another filter is refused on read
    // rather than read as a sandbox that asked for less.
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();
    let mut value = serde_json::to_value(&sandbox.spec).unwrap();
    value["syscall_filter"]["name"] = "PERMISSIVE".into();
    store_spec_text(&h, sandbox.id, &value.to_string());

    let read = sandbox_repo::get(&h.db.reader().unwrap(), sandbox.id);
    assert!(
        matches!(read, Err(StoreError::CorruptRow { .. })),
        "{read:?}"
    );
}

// A sandbox ended by its memory limit is recorded `FAILED` with `MEMORY`, read
// back with its ending; a task limit is recorded on any ending; and the store
// refuses `MEMORY` on an ending that is not a failure, event and all.
#[test]
fn a_process_ended_by_its_memory_limit_says_so_and_no_other_ending_claims_it() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();
    let before = event_count(&h);
    let refused = end(
        &h,
        &b,
        process.id,
        ProcessEnd {
            by_person: false,
            limit_reached: Some(LimitReached::Memory),
            ..EXITED_ZERO
        },
    );
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(event_count(&h), before);

    end(
        &h,
        &b,
        process.id,
        ProcessEnd {
            by_person: false,
            limit_reached: Some(LimitReached::Memory),
            status: ProcessStatus::Failed,
            exit_code: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        },
    )
    .unwrap();
    let stored = process_repo::get(&h.db.reader().unwrap(), process.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, ProcessStatus::Failed);
    assert_eq!(stored.limit_reached, Some(LimitReached::Memory));

    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();
    end(
        &h,
        &b,
        process.id,
        ProcessEnd {
            by_person: false,
            limit_reached: Some(LimitReached::Tasks),
            ..EXITED_ZERO
        },
    )
    .unwrap();
    let stored = process_repo::get(&h.db.reader().unwrap(), process.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.limit_reached, Some(LimitReached::Tasks));
}

// A process's record says which filter its launch applied, by name and version,
// and absent means none, which every process launched so far ran with. A
// process registered claiming a limit before it ended is refused.
#[test]
fn a_process_records_the_filter_its_launch_applied_and_none_when_none_was() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (sandbox, process) = registered(&h, &b);
    start(&h, &b, &sandbox, &process).unwrap();
    let stored = process_repo::get(&h.db.reader().unwrap(), process.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.applied_syscall_filter, None);

    let (mut sandbox, mut filtered) = registered(&h, &b);
    sandbox.id = h.world.next_id();
    filtered.sandbox_id = sandbox.id;
    filtered.applied_syscall_filter = Some(SyscallFilter {
        name: SyscallFilterName::Default,
        version: 1,
    });
    start(&h, &b, &sandbox, &filtered).unwrap();
    let stored = process_repo::get(&h.db.reader().unwrap(), filtered.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored, filtered);

    let (mut sandbox, mut claiming) = registered(&h, &b);
    sandbox.id = h.world.next_id();
    claiming.sandbox_id = sandbox.id;
    claiming.limit_reached = Some(LimitReached::Tasks);
    assert!(start(&h, &b, &sandbox, &claiming).is_err());
}

#[test]
fn a_spec_recorded_without_limits_secrets_or_gateway_reads_back_with_its_own_digest() {
    // A spec stored before the cgroup's limits, the secret references and the
    // gateway were recorded names none of them, reads back with none, and
    // serializes to the bytes it was stored as, so no recorded digest changes.
    let h = Harness::new();
    let b = h.bootstrap();
    let (mut sandbox, process) = registered(&h, &b);
    let recorded = concat!(
        r#"{"mounts":[{"target":"/workspace","source":"WORKSPACE","access":"READ_ONLY"}],"#,
        r#""network":"OFF","#,
        r#""limits":{"max_processes":256,"max_open_files":1024,"#,
        r#""max_file_size_bytes":1073741824,"core_dump_bytes":0},"#,
        r#""environment":["PATH","LANG","HOME"],"#,
        r#""syscall_filter":{"name":"DEFAULT","version":1}}"#
    );
    sandbox.spec_digest = oath_store::artifact::content_digest(recorded.as_bytes());
    start(&h, &b, &sandbox, &process).unwrap();
    store_spec_text(&h, sandbox.id, recorded);

    let read = sandbox_repo::get(&h.db.reader().unwrap(), sandbox.id)
        .unwrap()
        .unwrap();
    assert_eq!(read.spec, spec());
    assert_eq!(read.spec.canonical_bytes(), recorded.as_bytes());
    assert_eq!(
        oath_store::artifact::content_digest(&read.spec.canonical_bytes()),
        read.spec_digest
    );
}

#[test]
fn a_spec_naming_limits_secrets_and_a_gateway_round_trips_and_its_digest_covers_them() {
    // The cgroup's limits, a gateway's destinations, a secret reference and the
    // new mount sources are stored in the spec's JSON and read back whole, and
    // the digest over the spec's bytes moves with each.
    let h = Harness::new();
    let b = h.bootstrap();
    let (mut sandbox, process) = registered(&h, &b);
    sandbox.spec.limits.memory_max_bytes = Some(8 << 30);
    sandbox.spec.limits.memory_swap_max_bytes = Some(0);
    sandbox.spec.limits.tasks_max = Some(512);
    sandbox.spec.limits.cpu_weight = Some(50);
    sandbox.spec.network = NetworkPolicy::Gateway {
        destinations: vec!["crates.io:443".parse().unwrap()],
        local_network: Vec::new(),
    };
    sandbox.spec.secrets = vec![SecretReference {
        variable: "CARGO_REGISTRY_TOKEN".into(),
        binding_id: h.world.next_id(),
        form: SecretForm::StandIn,
    }];
    sandbox.spec.mounts.push(SandboxMount {
        target: "/workspace/vendor/.git".into(),
        source: MountSource::ProtectedPath,
        host_path: None,
        access: MountAccess::ReadOnly,
    });
    sandbox.spec_digest = oath_store::artifact::content_digest(&sandbox.spec.canonical_bytes());
    start(&h, &b, &sandbox, &process).unwrap();
    let read = sandbox_repo::get(&h.db.reader().unwrap(), sandbox.id)
        .unwrap()
        .unwrap();
    assert_eq!(read, sandbox);
    let mut without = sandbox.spec.clone();
    without.secrets.clear();
    assert_ne!(
        oath_store::artifact::content_digest(&without.canonical_bytes()),
        read.spec_digest
    );
}
