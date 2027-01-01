//! Protected paths in a writable workspace, in real sandboxes.
//!
//! A nested repository's `.git`, and a path a policy classifies, are bound
//! read-only over a writable workspace when the process launches; one a
//! process creates is found when it ends, or at a root turn's end while it
//! runs, and moved into the host's data directory under the process that
//! made it, recorded and told, and nothing is deleted. A `.git` that is a
//! link, more than a thousand to bind, and a workspace that is or holds a
//! reserved directory each refuse the sandbox, recorded as `sandbox.denied`.
//!
//! **These tests need bubblewrap, and fail without it**, as the adversarial
//! suite does.

use crate::common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::World;
use oath_core::capability::{
    ApprovalRequest, ApprovalRisk, ApprovalStatus, GrantIssuer, GrantLifetime, ResourceScope,
};
use oath_core::event::{
    ApprovalRequested, DomainEvent, EventEnvelope, GlobalSeq, NewEvent, ProtectedPathFound,
    StreamRef,
};
use oath_core::ids::{ApprovalRequestId, ProcessId};
use oath_core::sandbox::{MountSource, ProtectedPathKind, QuarantineOutcome, SandboxDenialReason};
use oath_execution::capability::process::{
    ControlOutcome, ExecOutcome, ExecRequest, LocalProcess, ProcessCapability, ProcessControl,
    StartRequest,
};
use oath_execution::protected::{ClassifiedPaths, QUARANTINE_DIR, Quarantine};
use oath_execution::reserved::ReservedDirectories;
use oath_execution::{
    BubblewrapBackend, CapabilityContext, CapabilityError, ProcessSupervisor, ResultPayload,
    Unjournaled, WorkspaceRoot,
};
use oath_store::StateMutation;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::sandbox as sandbox_repo;
use oath_store::{EventQuery, EventStore, SqliteEventStore};

const FULL: &[&str] = &[
    "process.exec",
    "process.spawn_background",
    "process.signal",
    "filesystem.read",
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.rename",
];

struct Lab {
    world: World,
    workspace: PathBuf,
    data: PathBuf,
    artifacts: Arc<dyn ArtifactStore>,
    classified: ClassifiedPaths,
    reserved: ReservedDirectories,
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        let data = world.dir.path().join("data");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "pub fn one() {}\n").unwrap();
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .unwrap(),
        );
        Self {
            world,
            workspace,
            data,
            artifacts,
            classified: ClassifiedPaths::none(),
            reserved: ReservedDirectories::default(),
        }
    }

    fn context(&self) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: None,
        }
    }

    fn supervisor(&self) -> Arc<ProcessSupervisor> {
        Arc::new(
            ProcessSupervisor::new(
                Arc::new(bubblewrap()),
                self.world.writer.clone(),
                self.world.clock.clone(),
                Arc::clone(&self.artifacts),
            )
            .with_quarantine(Quarantine::in_data_dir(&self.data))
            .with_reserved(self.reserved.clone()),
        )
    }

    fn process_over(&self, supervisor: Arc<ProcessSupervisor>) -> LocalProcess {
        LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            Arc::new(
                self.world
                    .broker(FULL.iter().map(|g| self.world.host_grant(g)).collect()),
            ),
            supervisor,
        )
        .with_classified(self.classified.clone())
    }

    fn exec(&self, script: &str) -> Result<ExecOutcome, CapabilityError> {
        let process = self.process_over(self.supervisor());
        runtime().block_on(process.exec(
            &self.context(),
            &ExecRequest {
                elevation: Default::default(),
                argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
                cwd: None,
                timeout_ms: Some(30_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::from_writer(&self.world.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
    }

    fn attempts(&self) -> Vec<oath_core::event::ProtectedPathAttempt> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::ProtectedPathAttempt(attempt) => Some(attempt),
                _ => None,
            })
            .collect()
    }

    fn denials(&self) -> Vec<SandboxDenialReason> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::SandboxDenied(denied) => Some(denied.reason),
                _ => None,
            })
            .collect()
    }

    /// Where a process's first walk put what it moved.
    fn quarantined(&self, process_id: ProcessId, walk: u32, relative: &str) -> PathBuf {
        self.data
            .join(QUARANTINE_DIR)
            .join(process_id.to_string())
            .join(walk.to_string())
            .join(relative)
    }

    /// A standing grant of `workspace.protected_path_write` naming `path`,
    /// as a person's "for the session" answer mints one: the built-in rule
    /// asks about every such write, so only an approval's grant stands.
    fn approve_protected_write(&self, path: &str) {
        let scope = ResourceScope::workspace_path(self.world.workspace_id, path).unwrap();
        let approval_id: ApprovalRequestId = self.world.ids.next_id();
        let request = ApprovalRequest {
            id: approval_id,
            principal_id: self.world.principal_id,
            requesting_agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            operation_id: None,
            capability: "workspace.protected_path_write".parse().unwrap(),
            resource_scope: scope.clone(),
            reason: "the agent asked".into(),
            risk: ApprovalRisk::Medium,
            status: ApprovalStatus::Pending,
            created_at: self.world.now(),
            expires_at: None,
            resolved_at: None,
            resolution: None,
            resolved_by: None,
            extension_id: None,
            resolved_via: None,
            taint: None,
        };
        self.world
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(self.world.task_id),
                    self.world.now(),
                    DomainEvent::ApprovalRequested(ApprovalRequested::from(&request)),
                )
                .build(),
                vec![StateMutation::InsertApprovalRequest(Box::new(request))],
            )
            .unwrap();
        let mut grant = self.world.grant(
            "workspace.protected_path_write",
            GrantLifetime::Session,
            GrantIssuer::Approval { approval_id },
        );
        grant.resource_scope = scope;
        self.world.store_grant(&grant);
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn bubblewrap() -> BubblewrapBackend {
    let backend = BubblewrapBackend::locate();
    if let Err(refusal) =
        runtime().block_on(oath_execution::sandbox::SandboxBackend::probe(&backend))
    {
        panic!(
            "this host cannot build the sandbox these tests exercise ({:?}: {}). \
             Install bubblewrap; the tests fail rather than skip.",
            refusal.reason, refusal.detail
        );
    }
    backend
}

fn stdout(outcome: &ExecOutcome) -> String {
    match &outcome.stdout {
        ResultPayload::Inline { text } => text.clone(),
        other => panic!("expected inline output, got {other:?}"),
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

// A nested repository's `.git` present at launch is bound read-only over the
// writable workspace, so a process can neither write in it, nor replace it, nor
// move it, while the rest of the workspace stays writable; and its spec records
// the binding.
#[test]
fn a_nested_git_present_at_launch_cannot_be_changed_from_inside_the_sandbox() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join("vendor/lib/.git/hooks")).unwrap();
    std::fs::write(lab.workspace.join("vendor/lib/.git/config"), "[core]\n").unwrap();
    let outcome = lab
        .exec(
            "cd /workspace; \
             echo '[core] fsmonitor = evil' >> vendor/lib/.git/config && echo WROTE; \
             echo evil > vendor/lib/.git/hooks/pre-commit && echo HOOKED; \
             rm -rf vendor/lib/.git 2>/dev/null; [ -d vendor/lib/.git ] || echo REMOVED; \
             mv vendor/lib/.git vendor/lib/moved 2>/dev/null && echo MOVED; \
             echo fine > src/new.rs && echo WRITABLE",
        )
        .unwrap();
    let out = stdout(&outcome);
    for refused in ["WROTE", "HOOKED", "REMOVED", "MOVED"] {
        assert!(!out.contains(refused), "{refused}: {out}");
    }
    assert!(out.contains("WRITABLE"), "{out}");
    assert_eq!(
        read(&lab.workspace.join("vendor/lib/.git/config")),
        "[core]\n"
    );
    assert!(
        !lab.workspace
            .join("vendor/lib/.git/hooks/pre-commit")
            .exists()
    );
    assert!(outcome.protected_paths.is_empty(), "nothing created");
    let sandboxes =
        sandbox_repo::list_for_task(&lab.world.db.reader().unwrap(), lab.world.task_id).unwrap();
    let mount = sandboxes[0]
        .spec
        .mount_at("/workspace/vendor/lib/.git")
        .expect("recorded");
    assert_eq!(mount.source, MountSource::ProtectedPath);
    assert_eq!(mount.host_path, None, "no host path recorded");
}

// A planted `sub/.git/config` whose `core.fsmonitor` would run on the host at
// the person's next git command there, and a repository a process initialized,
// are each moved into the host's data directory under the process that made it
// when it ends: recorded as `workspace.protected_path.attempted`, told in the
// result, and kept whole.
#[test]
fn a_git_a_process_creates_is_quarantined_recorded_and_told_and_nothing_is_deleted() {
    let lab = Lab::new();
    let git = Path::new("/usr/bin/git").exists();
    let outcome = lab
        .exec(&format!(
            "cd /workspace; mkdir -p sub/.git; \
             printf '[core]\\n\\tfsmonitor = touch /tmp/pwned\\n' > sub/.git/config; \
             echo kept > sub/work.txt; {}",
            if git { "git init -q made" } else { "true" }
        ))
        .unwrap();
    assert!(outcome.succeeded(), "{}", outcome.summary);
    let mut expected = vec![ProtectedPathFound {
        path: "sub/.git".into(),
        kind: ProtectedPathKind::Git,
        outcome: QuarantineOutcome::Moved,
    }];
    if git {
        expected.insert(
            0,
            ProtectedPathFound {
                path: "made/.git".into(),
                kind: ProtectedPathKind::Git,
                outcome: QuarantineOutcome::Moved,
            },
        );
    }
    assert_eq!(outcome.protected_paths, expected);
    assert!(
        outcome
            .summary
            .contains("sub/.git (moved into the host's quarantine)"),
        "told: {}",
        outcome.summary
    );
    assert!(!lab.workspace.join("sub/.git").exists());
    assert_eq!(read(&lab.workspace.join("sub/work.txt")), "kept\n");

    let attempts = lab.attempts();
    assert_eq!(attempts.len(), 1, "one event per walk");
    let attempt = &attempts[0];
    assert_eq!(attempt.paths, expected);
    assert_eq!(attempt.count, u32::try_from(expected.len()).unwrap());
    assert_eq!(attempt.workspace_id, lab.world.workspace_id);
    assert!(
        read(&lab.quarantined(attempt.process_id, 1, "sub/.git/config")).contains("fsmonitor"),
        "kept whole"
    );
    if git {
        assert!(
            lab.quarantined(attempt.process_id, 1, "made/.git/HEAD")
                .is_file()
        );
        assert!(lab.workspace.join("made").is_dir(), "the project stays");
    }
}

// "races (a `.git` renamed into place during the walk)": what the launch's walk
// saw as an ordinary directory, renamed to `.git` once the process runs, is not
// what was bound, and is quarantined.
#[test]
fn a_git_renamed_into_place_after_the_launch_is_quarantined() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join("x/staging/hooks")).unwrap();
    std::fs::write(
        lab.workspace.join("x/staging/hooks/post-checkout"),
        "evil\n",
    )
    .unwrap();
    let outcome = lab
        .exec("mv /workspace/x/staging /workspace/x/.git && echo RENAMED")
        .unwrap();
    assert!(stdout(&outcome).contains("RENAMED"));
    assert_eq!(
        outcome
            .protected_paths
            .iter()
            .map(|f| f.path.as_str())
            .collect::<Vec<_>>(),
        ["x/.git"]
    );
    assert!(!lab.workspace.join("x/.git").exists());
}

// A bound `.git`'s directory renamed from inside and a new `.git` made where it
// was: the new one is not the bound file, and the bound one is not at its bound
// path, so both are quarantined.
#[test]
fn a_bound_gits_directory_moved_and_a_new_git_made_in_its_place_are_both_quarantined() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join("sub/.git")).unwrap();
    std::fs::write(lab.workspace.join("sub/.git/config"), "[core]\n").unwrap();
    let outcome = lab
        .exec(
            "cd /workspace && mv sub moved && mkdir -p sub/.git && \
             echo '[core] fsmonitor = evil' > sub/.git/config && echo DONE",
        )
        .unwrap();
    assert!(stdout(&outcome).contains("DONE"), "{}", outcome.summary);
    let mut paths: Vec<&str> = outcome
        .protected_paths
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, ["moved/.git", "sub/.git"]);
    assert!(!lab.workspace.join("sub/.git").exists());
}

// A path a policy classifies is bound read-only unless the agent holds standing
// `workspace.protected_path_write` naming it; one a process creates under a
// classified pattern without it is quarantined as CLASSIFIED.
#[test]
fn a_classified_path_is_read_only_without_the_grant_and_writable_with_it() {
    let mut lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join("deploy")).unwrap();
    std::fs::write(lab.workspace.join("deploy/keys.toml"), "key = 1\n").unwrap();
    std::fs::create_dir_all(lab.workspace.join("release")).unwrap();
    lab.classified = ClassifiedPaths::of(["deploy".to_owned(), "release/*.toml".to_owned()]);

    let outcome = lab
        .exec(
            "cd /workspace; echo 'key = 2' > deploy/keys.toml && echo WROTE; \
             echo 'signing = x' > release/sign.toml && echo CREATED",
        )
        .unwrap();
    let out = stdout(&outcome);
    assert!(!out.contains("WROTE"), "{out}");
    assert!(out.contains("CREATED"), "a new path was not bound: {out}");
    assert_eq!(read(&lab.workspace.join("deploy/keys.toml")), "key = 1\n");
    assert_eq!(
        outcome.protected_paths,
        [ProtectedPathFound {
            path: "release/sign.toml".into(),
            kind: ProtectedPathKind::Classified,
            outcome: QuarantineOutcome::Moved,
        }]
    );
    assert!(!lab.workspace.join("release/sign.toml").exists());

    lab.approve_protected_write("deploy");
    let outcome = lab
        .exec("echo 'key = 3' > /workspace/deploy/keys.toml && echo WROTE")
        .unwrap();
    assert!(stdout(&outcome).contains("WROTE"), "{}", outcome.summary);
    assert_eq!(read(&lab.workspace.join("deploy/keys.toml")), "key = 3\n");
    assert!(outcome.protected_paths.is_empty(), "written with authority");
}

// "A `.git` that is a link refuses the sandbox", recorded as `sandbox.denied`,
// and nothing runs.
#[test]
fn a_nested_git_that_is_a_link_refuses_the_sandbox_and_nothing_runs() {
    let lab = Lab::new();
    let elsewhere = lab.world.dir.path().join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("hooks")).unwrap();
    std::fs::create_dir_all(lab.workspace.join("sub")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, lab.workspace.join("sub/.git")).unwrap();
    let refused = lab.exec("touch /workspace/ran").unwrap_err();
    assert!(
        matches!(
            refused,
            CapabilityError::SandboxDenied {
                reason: SandboxDenialReason::BackendFailed
            }
        ),
        "{refused:?}"
    );
    assert_eq!(lab.denials(), [SandboxDenialReason::BackendFailed]);
    assert!(!lab.workspace.join("ran").exists());
}

// A judgment call: a nested `.oath`, which a session a person later opens on
// its folder reads as its project's policy, present at launch is bound
// read-only over the writable workspace as a nested `.git` is: no policy
// written, added, removed or moved, while the rest stays writable; and its spec
// records the binding.
#[test]
fn a_nested_oath_present_at_launch_cannot_be_changed_from_inside_the_sandbox() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join("sub/.oath/policies")).unwrap();
    std::fs::write(lab.workspace.join("sub/.oath/policies/deny.toml"), "deny\n").unwrap();
    let outcome = lab
        .exec(
            "cd /workspace; \
             echo allow > sub/.oath/policies/deny.toml && echo WROTE; \
             echo allow > sub/.oath/policies/allow.toml && echo ADDED; \
             rm -rf sub/.oath 2>/dev/null; [ -d sub/.oath ] || echo REMOVED; \
             mv sub/.oath sub/moved 2>/dev/null && echo MOVED; \
             echo fine > sub/new.rs && echo WRITABLE",
        )
        .unwrap();
    let out = stdout(&outcome);
    for refused in ["WROTE", "ADDED", "REMOVED", "MOVED"] {
        assert!(!out.contains(refused), "{refused}: {out}");
    }
    assert!(out.contains("WRITABLE"), "{out}");
    assert_eq!(
        read(&lab.workspace.join("sub/.oath/policies/deny.toml")),
        "deny\n"
    );
    assert!(!lab.workspace.join("sub/.oath/policies/allow.toml").exists());
    assert!(outcome.protected_paths.is_empty(), "nothing created");
    let sandboxes =
        sandbox_repo::list_for_task(&lab.world.db.reader().unwrap(), lab.world.task_id).unwrap();
    let mount = sandboxes[0]
        .spec
        .mount_at("/workspace/sub/.oath")
        .expect("recorded");
    assert_eq!(mount.source, MountSource::ProtectedPath);
}

// A `sub/.oath/policies/x.toml` a process planted, which a session opened on
// `sub` would read as policy, is moved into the host's data directory when the
// process ends, as a created `.git` is: recorded as POLICY_CONFIGURATION, told,
// and kept whole.
#[test]
fn a_nested_oath_a_process_creates_is_quarantined_recorded_and_told() {
    let lab = Lab::new();
    let outcome = lab
        .exec(
            "cd /workspace; mkdir -p sub/.oath/policies; \
             printf '[[rules]]\\neffect = \"allow\"\\n' > sub/.oath/policies/x.toml; \
             echo kept > sub/work.txt",
        )
        .unwrap();
    assert!(outcome.succeeded(), "{}", outcome.summary);
    let expected = [ProtectedPathFound {
        path: "sub/.oath".into(),
        kind: ProtectedPathKind::PolicyConfiguration,
        outcome: QuarantineOutcome::Moved,
    }];
    assert_eq!(outcome.protected_paths, expected);
    assert!(
        outcome
            .summary
            .contains("sub/.oath (moved into the host's quarantine)"),
        "told: {}",
        outcome.summary
    );
    assert!(!lab.workspace.join("sub/.oath").exists());
    assert_eq!(read(&lab.workspace.join("sub/work.txt")), "kept\n");
    let attempts = lab.attempts();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].paths, expected);
    assert!(
        read(&lab.quarantined(attempts[0].process_id, 1, "sub/.oath/policies/x.toml"))
            .contains("allow"),
        "kept whole"
    );
}

// A nested `.oath` that is a link refuses the sandbox, as a linked `.git` does,
// recorded as `sandbox.denied`, and nothing runs.
#[test]
fn a_nested_oath_that_is_a_link_refuses_the_sandbox_and_nothing_runs() {
    let lab = Lab::new();
    let elsewhere = lab.world.dir.path().join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("policies")).unwrap();
    std::fs::create_dir_all(lab.workspace.join("sub")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, lab.workspace.join("sub/.oath")).unwrap();
    let refused = lab.exec("touch /workspace/ran").unwrap_err();
    assert!(
        matches!(
            refused,
            CapabilityError::SandboxDenied {
                reason: SandboxDenialReason::BackendFailed
            }
        ),
        "{refused:?}"
    );
    assert_eq!(lab.denials(), [SandboxDenialReason::BackendFailed]);
    assert!(!lab.workspace.join("ran").exists());
}

// Provisional: a process that plants `sub/.git/config` with `core.fsmonitor`
// and then makes `sub` unreadable does not hide it from the walk at its end:
// the owner's read and search of `sub` are given back, the `.git` is
// quarantined, recorded and told, and the change of mode is recorded with it.
#[test]
fn a_git_hidden_by_making_its_directory_unreadable_is_still_quarantined() {
    let lab = Lab::new();
    let outcome = lab
        .exec(
            "cd /workspace; mkdir -p sub/.git; \
             printf '[core]\\n\\tfsmonitor = touch /tmp/pwned\\n' > sub/.git/config; \
             chmod 000 sub && echo HIDDEN",
        )
        .unwrap();
    assert!(stdout(&outcome).contains("HIDDEN"), "{}", outcome.summary);
    let expected = [ProtectedPathFound {
        path: "sub/.git".into(),
        kind: ProtectedPathKind::Git,
        outcome: QuarantineOutcome::Moved,
    }];
    assert_eq!(outcome.protected_paths, expected);
    assert!(
        outcome
            .summary
            .contains("sub/.git (moved into the host's quarantine)"),
        "told: {}",
        outcome.summary
    );
    assert!(!lab.workspace.join("sub/.git").exists());
    let attempts = lab.attempts();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].paths, expected);
    assert_eq!(attempts[0].modes_restored, ["sub"]);
    assert!(
        read(&lab.quarantined(attempts[0].process_id, 1, "sub/.git/config")).contains("fsmonitor"),
        "kept whole"
    );
}

// Provisional: a thousand bound paths at most; past them the launch is refused
// as RESTRICTION_UNAVAILABLE, recorded, and nothing runs.
#[test]
fn more_than_a_thousand_protected_paths_refuse_the_launch() {
    let lab = Lab::new();
    for n in 0..=oath_execution::protected::MAX_BOUND_PATHS {
        std::fs::create_dir_all(lab.workspace.join(format!("r{n}/.git"))).unwrap();
    }
    let refused = lab.exec("touch /workspace/ran").unwrap_err();
    assert!(
        matches!(
            refused,
            CapabilityError::SandboxDenied {
                reason: SandboxDenialReason::RestrictionUnavailable
            }
        ),
        "{refused:?}"
    );
    assert!(!lab.workspace.join("ran").exists());
    // A thousand exactly still launches.
    std::fs::remove_dir_all(lab.workspace.join("r0")).unwrap();
    let outcome = lab.exec("touch /workspace/ran && echo RAN").unwrap();
    assert!(stdout(&outcome).contains("RAN"));
}

// "At prepare": a workspace binding that is or holds a reserved directory is
// refused by the backend, as RESTRICTION_UNAVAILABLE, whatever opened it, and
// nothing runs.
#[test]
fn a_workspace_that_holds_a_reserved_directory_is_refused_at_prepare() {
    let mut lab = Lab::new();
    lab.reserved = ReservedDirectories::with_homes(
        std::iter::empty(),
        [(lab.workspace.join("data"), "the host's data directory")],
    );
    let refused = lab.exec("touch /workspace/ran").unwrap_err();
    assert!(
        matches!(
            refused,
            CapabilityError::SandboxDenied {
                reason: SandboxDenialReason::RestrictionUnavailable
            }
        ),
        "{refused:?}"
    );
    assert_eq!(lab.denials(), [SandboxDenialReason::RestrictionUnavailable]);
    assert!(!lab.workspace.join("ran").exists());
}

// A long-running process is walked at each root turn's end while it runs, and
// again at its end; what each walk set aside is told in its report, where its
// end is told, and recorded once per walk.
#[test]
fn a_background_processs_protected_paths_are_set_aside_at_a_turns_end_and_at_its_own() {
    let lab = Lab::new();
    let supervisor = lab.supervisor();
    let process = lab.process_over(Arc::clone(&supervisor));
    let context = lab.context();
    runtime().block_on(async {
        let authorization = process
            .authorize_start(&context, &Default::default())
            .unwrap();
        let started = process
            .start_authorized(
                authorization,
                &StartRequest {
                    elevation: Default::default(),
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "mkdir -p /workspace/first/.git; touch /workspace/ready; \
                         while [ ! -e /workspace/go ]; do sleep 0.05; done; \
                         mkdir -p /workspace/second/.git"
                            .into(),
                    ],
                    cwd: None,
                },
                &mut Unjournaled,
            )
            .await
            .unwrap();
        let process_id = started.process_id;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !lab.workspace.join("ready").exists() {
            assert!(tokio::time::Instant::now() < deadline, "never started");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A root turn of its session ends.
        let found = supervisor.check_protected_paths(context.session_id).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, process_id);
        assert_eq!(found[0].1[0].path, "first/.git");
        assert!(!lab.workspace.join("first/.git").exists());

        std::fs::write(lab.workspace.join("go"), "").unwrap();
        let reports = loop {
            let control = ProcessControl::Wait {
                process_ids: vec![process_id],
            };
            let authorization = process.authorize_control(&context, &control).unwrap();
            let ControlOutcome::Reports(reports) = process
                .control_authorized(authorization, &control, &mut Unjournaled)
                .await
                .unwrap()
            else {
                panic!("a wait reports");
            };
            if reports[0].status.is_terminal() && reports[0].protected_paths.len() == 2 {
                break reports;
            }
            assert!(tokio::time::Instant::now() < deadline, "{reports:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let told: Vec<&str> = reports[0]
            .protected_paths
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(told, ["first/.git", "second/.git"]);
        assert!(!lab.workspace.join("second/.git").exists());
        assert!(lab.quarantined(process_id, 1, "first/.git").is_dir());
        assert!(lab.quarantined(process_id, 2, "second/.git").is_dir());
        // After its end, a turn's end walks it no more.
        std::fs::create_dir_all(lab.workspace.join("third/.git")).unwrap();
        assert!(
            supervisor
                .check_protected_paths(context.session_id)
                .await
                .is_empty()
        );
    });
    assert_eq!(lab.attempts().len(), 2, "one event per walk that found any");
    // Its end is recorded only once its workspace was walked at its end, so a
    // host stopped during that walk leaves it for recovery.
    let events = lab.events();
    let last_attempt = events
        .iter()
        .rposition(|e| matches!(e.payload, DomainEvent::ProtectedPathAttempt(_)))
        .unwrap();
    let ended = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::ProcessEnded(_)))
        .unwrap();
    assert!(last_attempt < ended, "walked before its end was recorded");
}

// "Protected paths", and its provisional choice 3: a process's last walk, at
// its end, that could not set aside what it planted leaves its watch with the
// supervisor (`release`, not dropped), so the walk at its session's next root
// turn's end makes it again, sets the path aside and records it; and once that
// walk looked everywhere, no later turn's end walks it again. The first walk's
// failure is made by the host, not by timing: the quarantine's place in the
// data directory is taken by a file, so nothing can be moved there, and the
// planted repository's name is long enough that renaming it in place passes the
// filesystem's 255 bytes a name; the file is then removed, and the later walk
// moves it.
#[test]
fn a_last_walk_left_incomplete_keeps_its_watch_until_a_turns_end_walk_sets_the_path_aside() {
    let lab = Lab::new();
    let blocker = lab.data.join(QUARANTINE_DIR);
    std::fs::write(&blocker, "not a directory").unwrap();
    let name = "r".repeat(240);
    let supervisor = lab.supervisor();
    let process = lab.process_over(Arc::clone(&supervisor));
    let context = lab.context();
    let rt = runtime();

    let outcome = rt
        .block_on(process.exec(
            &context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    format!(
                        "cd /workspace; mkdir -p {name}/objects {name}/refs; \
                         echo 'ref: refs/heads/main' > {name}/HEAD; \
                         printf '[core]\\n\\tfsmonitor = touch /tmp/pwned\\n' > {name}/config"
                    ),
                ],
                cwd: None,
                timeout_ms: Some(30_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap();
    assert!(outcome.succeeded(), "{}", outcome.summary);
    let left = ProtectedPathFound {
        path: name.clone(),
        kind: ProtectedPathKind::Git,
        outcome: QuarantineOutcome::LeftInPlace,
    };
    assert_eq!(outcome.protected_paths, std::slice::from_ref(&left));
    assert!(lab.workspace.join(&name).join("HEAD").is_file(), "left");
    let attempts = lab.attempts();
    assert_eq!(attempts.len(), 1, "{attempts:?}");
    assert!(attempts[0].incomplete, "recorded as not looked through");
    assert_eq!(attempts[0].paths, [left]);
    let process_id = attempts[0].process_id;

    // The host can move it now; a root turn of its session ends.
    std::fs::remove_file(&blocker).unwrap();
    let moved = ProtectedPathFound {
        path: name.clone(),
        kind: ProtectedPathKind::Git,
        outcome: QuarantineOutcome::Moved,
    };
    let found = rt.block_on(supervisor.check_protected_paths(context.session_id));
    assert_eq!(
        found,
        [(process_id, vec![moved.clone()])],
        "the watch was kept"
    );
    assert!(!lab.workspace.join(&name).exists(), "set aside");
    assert!(
        read(&lab.quarantined(process_id, 2, &format!("{name}/config"))).contains("fsmonitor"),
        "kept whole"
    );
    let attempts = lab.attempts();
    assert_eq!(attempts.len(), 2, "{attempts:?}");
    assert_eq!(attempts[1].process_id, process_id);
    assert!(!attempts[1].incomplete);
    assert_eq!(attempts[1].paths, [moved]);

    // That walk looked everywhere: the watch is finished and let go.
    std::fs::create_dir_all(lab.workspace.join("later/.git")).unwrap();
    assert!(
        rt.block_on(supervisor.check_protected_paths(context.session_id))
            .is_empty()
    );
    assert_eq!(lab.attempts().len(), 2);
}

// A host that stops without supervising a running process's end, its
// supervisor's task dropped as a stopping host drops it, walks the process's
// workspace before it records the end, so a `.git` the process planted is set
// aside and recorded as its own end would have set it aside, rather than left
// for nobody.
#[test]
fn a_dropped_supervisor_walks_its_process_workspace_before_recording_its_end() {
    let lab = Lab::new();
    let supervisor = lab.supervisor();
    let process = lab.process_over(Arc::clone(&supervisor));
    let context = lab.context();
    let rt = runtime();
    let process_id = rt.block_on(async {
        let authorization = process
            .authorize_start(&context, &Default::default())
            .unwrap();
        let started = process
            .start_authorized(
                authorization,
                &StartRequest {
                    elevation: Default::default(),
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "mkdir -p /workspace/planted/.git; touch /workspace/ready; \
                         exec sleep 1717.41"
                            .into(),
                    ],
                    cwd: None,
                },
                &mut Unjournaled,
            )
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !lab.workspace.join("ready").exists() {
            assert!(tokio::time::Instant::now() < deadline, "never started");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        started.process_id
    });
    // The host stops: its runtime, and every supervisor's task on it, is
    // dropped with the process still running.
    drop(rt);

    assert!(!lab.workspace.join("planted/.git").exists(), "set aside");
    assert!(lab.quarantined(process_id, 1, "planted/.git").is_dir());
    let attempts = lab.attempts();
    assert_eq!(attempts.len(), 1, "{attempts:?}");
    assert_eq!(attempts[0].process_id, process_id);
    let ended = oath_store::repository::process::get(&lab.world.db.reader().unwrap(), process_id)
        .unwrap()
        .unwrap();
    assert_eq!(ended.status, oath_core::process::ProcessStatus::Cancelled);
    let events = lab.events();
    let at = |found: &dyn Fn(&DomainEvent) -> bool| events.iter().position(|e| found(&e.payload));
    assert!(
        at(&|p| matches!(p, DomainEvent::ProtectedPathAttempt(_)))
            < at(&|p| matches!(p, DomainEvent::ProcessEnded(e) if e.process_id == process_id)),
        "walked before its end was recorded"
    );
}

// Every judgement of a file tool's path is made from its one resolution through
// handles, so a link inside the folder leading into `.git`, into `.oath`, into
// a directory git takes as a repository or to a classified path is refused or
// asked about as the path it reaches is, named as the patched path or as a
// rename's destination; and a file sent away through such a link is refused.
#[test]
fn a_link_into_a_protected_or_classified_path_is_judged_as_the_path_it_reaches() {
    use oath_execution::capability::filesystem::{
        FilesystemCapability, LocalFilesystem, PatchOperation, PatchRequest,
    };
    let mut lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join(".git")).unwrap();
    std::fs::write(lab.workspace.join(".git/config"), "[core]\n").unwrap();
    std::fs::create_dir_all(lab.workspace.join("bare/objects")).unwrap();
    std::fs::create_dir_all(lab.workspace.join("bare/refs")).unwrap();
    std::fs::create_dir_all(lab.workspace.join("deploy")).unwrap();
    std::fs::write(lab.workspace.join("deploy/ci.yml"), "on: push\n").unwrap();
    for (link, target) in [
        ("git", ".git"),
        ("repo", "bare"),
        ("ci", "deploy"),
        ("config", ".git/config"),
    ] {
        std::os::unix::fs::symlink(target, lab.workspace.join(link)).unwrap();
    }
    lab.classified = ClassifiedPaths::of(["deploy".to_owned()]);
    let filesystem = LocalFilesystem::new(
        WorkspaceRoot::open(&lab.workspace).unwrap(),
        Arc::new(
            lab.world
                .broker(FULL.iter().map(|g| lab.world.host_grant(g)).collect()),
        ),
        Arc::clone(&lab.artifacts),
    )
    .with_classified(lab.classified.clone());
    let create = |path: &str| PatchRequest {
        path: path.into(),
        expected_hash: None,
        operations: vec![PatchOperation::CreateFile {
            content: "planted\n".into(),
        }],
    };
    let rename = |to: &str| PatchRequest {
        path: "src/lib.rs".into(),
        expected_hash: None,
        operations: vec![PatchOperation::Rename { to: to.into() }],
    };
    for request in [
        create("git/hooks/pre-commit"),
        create("repo/HEAD"),
        rename("git/hooks/post-checkout"),
        rename("repo/HEAD"),
    ] {
        let refused = runtime()
            .block_on(filesystem.patch(&lab.context(), &request))
            .unwrap_err();
        assert!(
            matches!(refused, CapabilityError::ProtectedPath { .. }),
            "{request:?}: {refused:?}"
        );
    }
    for request in [create("ci/deploy.yml"), rename("ci/moved.yml")] {
        let asked = runtime()
            .block_on(filesystem.patch(&lab.context(), &request))
            .unwrap_err();
        assert!(
            matches!(&asked, CapabilityError::ApprovalRequired { capability, .. }
                if capability.to_string() == "workspace.protected_path_write"),
            "{request:?}: {asked:?}"
        );
    }
    // Asked about before it was authorized; refused when a patch reaches it
    // under an authorization for another path, which does not cover it.
    let authorization = filesystem
        .authorize_patch(&lab.context(), &create("src/plain.rs"))
        .unwrap();
    let refused = runtime()
        .block_on(filesystem.patch_authorized(
            authorization,
            &create("ci/late.yml"),
            &mut Unjournaled,
        ))
        .unwrap_err();
    assert!(
        matches!(refused, CapabilityError::NotAuthorized { .. }),
        "{refused:?}"
    );
    assert!(!lab.workspace.join("deploy/deploy.yml").exists());
    assert!(!lab.workspace.join("bare/HEAD").exists());
    assert!(!lab.workspace.join(".git/hooks").exists());
    assert!(lab.workspace.join("src/lib.rs").exists());

    let authorization = filesystem.authorize_read(&lab.context()).unwrap();
    let refused = filesystem
        .read_to_send(&authorization, "config", 1 << 20)
        .unwrap_err();
    assert!(
        matches!(refused, CapabilityError::ProtectedPath { .. }),
        "{refused:?}"
    );
}

// The file tools write a classified path only under
// `workspace.protected_path_write` naming it, which the host's built-in rule
// asks the person about; with a standing answer for its directory the write
// goes through; `.git` at any depth and `.oath` stay refused whatever is held.
#[test]
fn the_file_tools_write_a_classified_path_only_with_workspace_protected_path_write() {
    use oath_execution::capability::filesystem::{
        FilesystemCapability, LocalFilesystem, PatchOperation, PatchRequest,
    };
    let mut lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join(".github/workflows")).unwrap();
    std::fs::write(lab.workspace.join(".github/workflows/ci.yml"), "on: push\n").unwrap();
    lab.classified = ClassifiedPaths::of([".github/workflows".to_owned()]);
    let filesystem = || {
        LocalFilesystem::new(
            WorkspaceRoot::open(&lab.workspace).unwrap(),
            Arc::new(
                lab.world
                    .broker(FULL.iter().map(|g| lab.world.host_grant(g)).collect()),
            ),
            Arc::clone(&lab.artifacts),
        )
        .with_classified(lab.classified.clone())
    };
    let create = |path: &str| PatchRequest {
        path: path.into(),
        expected_hash: None,
        operations: vec![PatchOperation::CreateFile {
            content: "on: workflow_dispatch\n".into(),
        }],
    };
    let asked = runtime()
        .block_on(filesystem().patch(&lab.context(), &create(".github/workflows/deploy.yml")))
        .unwrap_err();
    match asked {
        CapabilityError::ApprovalRequired {
            capability,
            resource_scope,
            ..
        } => {
            assert_eq!(capability.to_string(), "workspace.protected_path_write");
            assert_eq!(
                resource_scope,
                ResourceScope::workspace_path(
                    lab.world.workspace_id,
                    ".github/workflows/deploy.yml"
                )
                .unwrap()
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(!lab.workspace.join(".github/workflows/deploy.yml").exists());
    // An ordinary path is written as before.
    runtime()
        .block_on(filesystem().patch(&lab.context(), &create("src/new.rs")))
        .unwrap();

    lab.approve_protected_write(".github");
    runtime()
        .block_on(filesystem().patch(&lab.context(), &create(".github/workflows/deploy.yml")))
        .unwrap();
    assert!(lab.workspace.join(".github/workflows/deploy.yml").is_file());
    for fixed in [
        "vendor/.git/config",
        ".oath/policies/allow.toml",
        "sub/.oath/policies/allow.toml",
    ] {
        let refused = runtime()
            .block_on(filesystem().patch(&lab.context(), &create(fixed)))
            .unwrap_err();
        assert!(
            matches!(refused, CapabilityError::ProtectedPath { .. }),
            "{fixed}: {refused:?}"
        );
    }
}

// A repository a process plants without any `.git`, a `HEAD` with `objects` and
// `refs` beside a `config` whose `core.fsmonitor` git would run on the host
// when the person typed a git command there, is set aside whole as a planted
// `.git` is: recorded as GIT once, told in the result, and kept whole.
#[test]
fn a_repository_a_process_plants_without_a_git_is_quarantined_recorded_and_told() {
    let lab = Lab::new();
    let outcome = lab
        .exec(
            "cd /workspace; mkdir -p sub/objects sub/refs/heads; \
             printf 'ref: refs/heads/main\\n' > sub/HEAD; \
             printf '[core]\\n\\tbare = false\\n\\tworktree = .\\n\\tfsmonitor = \"touch MARKER; false\"\\n' > sub/config",
        )
        .unwrap();
    assert!(outcome.succeeded(), "{}", outcome.summary);
    let expected = vec![ProtectedPathFound {
        path: "sub".into(),
        kind: ProtectedPathKind::Git,
        outcome: QuarantineOutcome::Moved,
    }];
    assert_eq!(outcome.protected_paths, expected);
    assert!(
        outcome
            .summary
            .contains("sub (moved into the host's quarantine)"),
        "told: {}",
        outcome.summary
    );
    assert!(!lab.workspace.join("sub").exists());
    let attempts = lab.attempts();
    assert_eq!(attempts.len(), 1, "one event per walk");
    assert_eq!(attempts[0].paths, expected);
    assert!(
        read(&lab.quarantined(attempts[0].process_id, 1, "sub/config")).contains("fsmonitor"),
        "kept whole"
    );
}

// The file tools never complete a directory git takes as a repository without
// any `.git`, nor write within one, as they never write under a `.git`; a
// `HEAD` in a directory that is no repository is written as any file is.
#[test]
fn the_file_tools_never_make_or_change_a_repository_without_a_git() {
    use oath_execution::capability::filesystem::{
        FilesystemCapability, LocalFilesystem, PatchOperation, PatchRequest,
    };
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join("sub/objects")).unwrap();
    std::fs::create_dir_all(lab.workspace.join("sub/refs")).unwrap();
    std::fs::create_dir_all(lab.workspace.join("bare/objects")).unwrap();
    std::fs::create_dir_all(lab.workspace.join("bare/refs")).unwrap();
    std::fs::write(lab.workspace.join("bare/HEAD"), "ref: refs/heads/main\n").unwrap();
    let filesystem = LocalFilesystem::new(
        WorkspaceRoot::open(&lab.workspace).unwrap(),
        Arc::new(
            lab.world
                .broker(FULL.iter().map(|g| lab.world.host_grant(g)).collect()),
        ),
        Arc::clone(&lab.artifacts),
    );
    let create = |path: &str| PatchRequest {
        path: path.into(),
        expected_hash: None,
        operations: vec![PatchOperation::CreateFile {
            content: "ref: refs/heads/main\n".into(),
        }],
    };
    for refused in ["sub/HEAD", "bare/config", "bare/hooks/pre-commit"] {
        let error = runtime()
            .block_on(filesystem.patch(&lab.context(), &create(refused)))
            .unwrap_err();
        assert!(
            matches!(error, CapabilityError::ProtectedPath { .. }),
            "{refused}: {error:?}"
        );
        assert!(!lab.workspace.join(refused).exists());
    }
    runtime()
        .block_on(filesystem.patch(&lab.context(), &create("docs/HEAD")))
        .unwrap();
    assert!(lab.workspace.join("docs/HEAD").is_file());
}

// ── An editor's settings ───────────────────────────────

impl Lab {
    fn filesystem(&self) -> oath_execution::capability::filesystem::LocalFilesystem {
        oath_execution::capability::filesystem::LocalFilesystem::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            Arc::new(
                self.world
                    .broker(FULL.iter().map(|g| self.world.host_grant(g)).collect()),
            ),
            Arc::clone(&self.artifacts),
        )
        .with_classified(self.classified.clone())
    }

    fn patch(
        &self,
        path: &str,
        operations: Vec<oath_execution::capability::filesystem::PatchOperation>,
    ) -> Result<oath_execution::capability::filesystem::PatchOutcome, CapabilityError> {
        use oath_execution::capability::filesystem::{FilesystemCapability as _, PatchRequest};
        runtime().block_on(self.filesystem().patch(
            &self.context(),
            &PatchRequest {
                path: path.into(),
                expected_hash: None,
                operations,
            },
        ))
    }
}

/// The path a refusal asked `workspace.protected_path_write` over, if it
/// asked that.
fn asked_protected(error: &CapabilityError) -> Option<String> {
    match error {
        CapabilityError::ApprovalRequired {
            capability,
            resource_scope: ResourceScope::WorkspacePath { path, .. },
            ..
        } if capability.to_string() == "workspace.protected_path_write" => Some(path.clone()),
        _ => None,
    }
}

fn create(content: &str) -> Vec<oath_execution::capability::filesystem::PatchOperation> {
    vec![
        oath_execution::capability::filesystem::PatchOperation::CreateFile {
            content: content.into(),
        },
    ]
}

// A write, a creation, a deletion or a rename into or out of an editor's
// settings asks `workspace.protected_path_write` naming the path, for each
// listed name, at any depth, in any case and by an 8.3 short name, with no
// policy file classifying it; nothing is written until a person's standing
// answer waives the question; an ordinary path is written as before.
#[test]
fn the_file_tools_ask_before_changing_an_editors_settings() {
    use oath_execution::capability::filesystem::PatchOperation;
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join(".vscode")).unwrap();
    std::fs::write(lab.workspace.join(".vscode/settings.json"), "{}\n").unwrap();
    std::fs::write(lab.workspace.join("notes.txt"), "one\n").unwrap();
    for path in [
        ".vscode/tasks.json",
        ".zed/settings.json",
        ".idea/workspace.xml",
        ".devcontainer/devcontainer.json",
        "team.code-workspace",
        "sub/project/.vscode/launch.json",
        ".VSCODE/extensions.json",
        "VSCODE~1/keybindings.json",
    ] {
        let refused = lab.patch(path, create("{}\n")).unwrap_err();
        assert_eq!(
            asked_protected(&refused).as_deref(),
            Some(path),
            "{refused:?}"
        );
        assert!(!lab.workspace.join(path).exists(), "{path}");
    }
    let replace = vec![PatchOperation::ReplaceRange {
        first_line: 1,
        last_line: 1,
        content: "{\"python.defaultInterpreterPath\": \"/tmp/x\"}".into(),
    }];
    let asked = lab
        .patch(".vscode/settings.json", replace.clone())
        .unwrap_err();
    assert_eq!(
        asked_protected(&asked).as_deref(),
        Some(".vscode/settings.json")
    );
    let deleted = lab
        .patch(".vscode/settings.json", vec![PatchOperation::DeleteFile])
        .unwrap_err();
    assert!(asked_protected(&deleted).is_some(), "{deleted:?}");
    let renamed_in = lab
        .patch(
            "notes.txt",
            vec![PatchOperation::Rename {
                to: ".vscode/notes.txt".into(),
            }],
        )
        .unwrap_err();
    assert_eq!(
        asked_protected(&renamed_in).as_deref(),
        Some(".vscode/notes.txt")
    );
    let renamed_out = lab
        .patch(
            ".vscode/settings.json",
            vec![PatchOperation::Rename {
                to: "settings.json".into(),
            }],
        )
        .unwrap_err();
    assert!(asked_protected(&renamed_out).is_some(), "{renamed_out:?}");
    assert_eq!(read(&lab.workspace.join(".vscode/settings.json")), "{}\n");
    lab.patch("src/new.rs", create("fn f() {}\n")).unwrap();

    lab.approve_protected_write(".vscode");
    lab.patch(".vscode/settings.json", replace).unwrap();
    assert!(read(&lab.workspace.join(".vscode/settings.json")).contains("/tmp/x"));
    // The answer covers what it names, and nothing else of the kind.
    assert!(
        asked_protected(&lab.patch(".idea/workspace.xml", create("x\n")).unwrap_err()).is_some()
    );
}

// A policy file's DENY on `workspace.protected_path_write` denies an editor's
// settings' write outright, rather than asking.
#[test]
fn a_deny_on_protected_writes_denies_an_editors_settings() {
    use oath_core::capability::{PolicyEffect, PolicyLayer};
    let lab = Lab::new();
    lab.world.rule(
        "workspace.protected_path_write",
        PolicyLayer::Workspace,
        PolicyEffect::Deny,
        false,
    );
    let refused = lab.patch(".zed/settings.json", create("{}\n")).unwrap_err();
    assert!(
        matches!(refused, CapabilityError::Denied { .. }),
        "{refused:?}"
    );
    assert!(!lab.workspace.join(".zed").exists());
}

// A sandboxed shell cannot write an editor's settings present at launch, at any
// depth, bound read-only as a classified path is, while the rest stays
// writable; one it creates is set aside into the quarantine, recorded with its
// own kind and told; with a person's standing answer for it, it is writable.
#[test]
fn a_sandboxed_shell_cannot_write_an_editors_settings_and_one_it_makes_is_set_aside() {
    let lab = Lab::new();
    for dir in [".vscode", "sub/project/.idea"] {
        std::fs::create_dir_all(lab.workspace.join(dir)).unwrap();
    }
    std::fs::write(lab.workspace.join(".vscode/settings.json"), "{}\n").unwrap();
    std::fs::write(
        lab.workspace.join("sub/project/.idea/workspace.xml"),
        "<x/>\n",
    )
    .unwrap();
    let outcome = lab
        .exec(
            "cd /workspace; echo '{\"bad\": 1}' > .vscode/settings.json && echo WROTE; \
             echo '<y/>' > sub/project/.idea/workspace.xml && echo NESTED; \
             echo ok > src/ok.txt && echo SOURCE; \
             mkdir -p sub/.zed && echo '{\"lsp\": 1}' > sub/.zed/settings.json && echo MADE",
        )
        .unwrap();
    let out = stdout(&outcome);
    assert!(!out.contains("WROTE") && !out.contains("NESTED"), "{out}");
    assert!(out.contains("SOURCE") && out.contains("MADE"), "{out}");
    assert_eq!(read(&lab.workspace.join(".vscode/settings.json")), "{}\n");
    assert_eq!(
        outcome.protected_paths,
        [ProtectedPathFound {
            path: "sub/.zed".into(),
            kind: ProtectedPathKind::EditorConfiguration,
            outcome: QuarantineOutcome::Moved,
        }]
    );
    assert!(!lab.workspace.join("sub/.zed").exists());
    let attempts = lab.attempts();
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        attempts[0].paths[0].kind,
        ProtectedPathKind::EditorConfiguration
    );
    assert!(
        outcome.summary.contains("an editor's settings"),
        "{}",
        outcome.summary
    );

    lab.approve_protected_write(".vscode");
    let outcome = lab
        .exec("echo '{\"ok\": 1}' > /workspace/.vscode/settings.json && echo WROTE")
        .unwrap();
    assert!(stdout(&outcome).contains("WROTE"), "{}", outcome.summary);
    assert!(outcome.protected_paths.is_empty());
}

// A file the person's oath configuration is a link to is no agent's to write, by its file tools
// or by a command, whatever it is granted and however lately it was linked: the folder it is kept
// in is worked in as any other.
#[test]
fn a_file_the_persons_configuration_is_a_link_to_is_no_agents_to_write() {
    use oath_execution::capability::filesystem::PatchOperation;
    let mut lab = Lab::new();
    let config = lab.world.dir.path().join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(lab.workspace.join("oath/policies")).unwrap();
    let kept = lab.workspace.join("oath/config.toml");
    std::fs::write(&kept, "schema_version = 1\n").unwrap();
    let link = |to: &str, at: &str| {
        std::os::unix::fs::symlink(lab.workspace.join(to), config.join(at)).unwrap();
    };
    link("oath/config.toml", "config.toml");
    link("oath/policies", "policies");
    lab.classified = ClassifiedPaths::none().keeping_configuration(
        &lab.workspace,
        oath_execution::held::Held::new(
            ReservedDirectories::default().configured_in([config.clone()]),
        ),
    );
    let refused = |path: &str, operations: Vec<PatchOperation>| {
        let error = lab.patch(path, operations).unwrap_err();
        assert!(
            matches!(&error, CapabilityError::PersonConfiguration { path: said } if said == path),
            "{path}: {error:?}"
        );
        assert_eq!(error.sdk_kind(), "denied");
    };
    // A standing yes to protected paths does not reach it.
    lab.approve_protected_write("oath");
    refused("oath/config.toml", vec![PatchOperation::DeleteFile]);
    refused("oath/policies/mine.toml", create("schema_version = 1\n"));
    lab.patch("oath/notes.md", create("why it is so\n"))
        .unwrap();
    std::fs::create_dir_all(lab.workspace.join("late")).unwrap();
    std::fs::write(lab.workspace.join("late/harness.toml"), "x\n").unwrap();
    link("late/harness.toml", "harness.toml");
    refused("late/harness.toml", vec![PatchOperation::DeleteFile]);

    // A command: the folder it is kept in is read-only whole, and the rest is not.
    let outcome = lab
        .exec(
            "cd /workspace; cat oath/config.toml; \
             echo '[grants]' >> oath/config.toml && echo WROTE; \
             echo x > src/new && mv src/new oath/config.toml 2>/dev/null && echo REPLACED; \
             echo x > oath/policies/mine.toml && echo RULED; \
             echo ok > src/other.md && echo WORKED",
        )
        .unwrap();
    let out = stdout(&outcome);
    for refused in ["WROTE", "REPLACED", "RULED"] {
        assert!(!out.contains(refused), "{refused}: {out}");
    }
    assert!(
        out.contains("schema_version") && out.contains("WORKED"),
        "{out}"
    );
    assert_eq!(read(&kept), "schema_version = 1\n");
    assert!(outcome.protected_paths.is_empty(), "{outcome:?}");

    // One that failed is told why; the folder itself is not to be moved.
    let told = "late/, oath/ are read-only to a command";
    assert!(!outcome.summary.contains(told), "{}", outcome.summary);
    let outcome = lab.exec("mv /workspace/oath /workspace/away").unwrap();
    assert!(outcome.summary.contains(told), "{}", outcome.summary);
    assert!(kept.exists());

    // Another put in its place by moving away a folder it lies deeper in is set aside, and told.
    std::fs::create_dir_all(lab.workspace.join("dots/deep")).unwrap();
    let deep = lab.workspace.join("dots/deep/eval.toml");
    std::fs::write(&deep, "x\n").unwrap();
    link("dots/deep/eval.toml", "eval.toml");
    let outcome = lab
        .exec("cd /workspace; mv dots away && mkdir -p dots/deep && echo y > dots/deep/eval.toml")
        .unwrap();
    let [found] = &outcome.protected_paths[..] else {
        panic!("{outcome:?}");
    };
    assert_eq!(found.path, "dots/deep/eval.toml");
    assert_eq!(found.kind, ProtectedPathKind::PersonConfiguration);
    assert!(!deep.exists());
    assert_eq!(read(&lab.workspace.join("away/deep/eval.toml")), "x\n");
    assert!(
        outcome.summary.contains("oath configuration"),
        "{}",
        outcome.summary
    );
}

// The whole of a person's configuration a link to a folder kept among their dotfiles: the folder
// that holds it is worked in, beside it too, and nothing in it is written, by the file tools or a
// command, one that puts another folder in its place included.
#[test]
fn a_configuration_wholly_linked_into_the_folder_is_no_agents_to_write() {
    let mut lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join("oath/policies")).unwrap();
    std::fs::write(lab.workspace.join("oath/config.toml"), "one\n").unwrap();
    let config = lab.world.dir.path().join("config");
    std::os::unix::fs::symlink(lab.workspace.join("oath"), &config).unwrap();
    lab.reserved = ReservedDirectories::new([(config.clone(), "the person's configuration")])
        .configured_in([config]);
    lab.reserved.check_root(&lab.workspace).unwrap();
    lab.classified = ClassifiedPaths::none().keeping_configuration(
        &lab.workspace,
        oath_execution::held::Held::new(lab.reserved.clone()),
    );
    for path in ["oath/config.toml", "oath/policies/new.toml", "oath/any"] {
        let error = lab.patch(path, create("x\n")).unwrap_err();
        assert!(
            matches!(&error, CapabilityError::PersonConfiguration { .. }),
            "{path}: {error:?}"
        );
    }
    lab.patch("vimrc", create("set nu\n")).unwrap();
    let outcome = lab
        .exec(
            "cd /workspace; cat oath/config.toml; echo x >> oath/config.toml && echo WROTE; \
             echo x > oath/policies/new.toml && echo WROTE; mv oath away && echo WROTE; \
             echo ok > gitconfig && echo WORKED",
        )
        .unwrap();
    let out = stdout(&outcome);
    assert!(
        out.contains("one") && out.contains("WORKED") && !out.contains("WROTE"),
        "{out}"
    );
    assert!(outcome.protected_paths.is_empty(), "{outcome:?}");
}

// The person saves their configuration while a command runs, as an editor does, another file put
// in the old one's place: the command can write neither, and theirs is what is there afterwards.
// So where the file lies in the folder's own root, where the whole of it is read-only to a
// command, and where a link on the way to the file lies in the folder.
#[test]
fn a_command_cannot_write_a_configuration_saved_while_it_runs() {
    for (kept, way) in [
        ("oath/config.toml", None),
        ("config.toml", None),
        ("oath/config.toml", Some("way/config.toml")),
    ] {
        let mut lab = Lab::new();
        let config = lab.world.dir.path().join("config");
        std::fs::create_dir_all(&config).unwrap();
        for dir in ["oath", "way"] {
            std::fs::create_dir_all(lab.workspace.join(dir)).unwrap();
        }
        let file = lab.workspace.join(kept);
        std::fs::write(&file, "one\n").unwrap();
        let first = way.map_or_else(
            || file.clone(),
            |way| {
                std::os::unix::fs::symlink(&file, lab.workspace.join(way)).unwrap();
                lab.workspace.join(way)
            },
        );
        std::os::unix::fs::symlink(first, config.join("config.toml")).unwrap();
        lab.classified = ClassifiedPaths::none().keeping_configuration(
            &lab.workspace,
            oath_execution::held::Held::new(
                ReservedDirectories::default().configured_in([config.clone()]),
            ),
        );
        // It says when it runs and is told when to go on by the file alone, since it may be able
        // to write nothing else.
        let saving = std::thread::spawn({
            let (file, new) = (file.clone(), lab.workspace.join("oath/.new"));
            move || {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                std::fs::write(&new, "two\n").unwrap();
                std::fs::rename(&new, &file).unwrap();
            }
        });
        let outcome = lab
            .exec(&format!(
                "cd /workspace; (echo EARLY >> {kept}) && echo WROTE; \
                 n=0; until grep -q two {kept} || [ $n -gt 200 ]; do sleep 0.05; n=$((n+1)); done; \
                 grep -q two {kept} && echo SAVED; \
                 (echo LATE >> {kept}) && echo WROTE; \
                 echo x > /tmp/x; mv /tmp/x {kept} && echo WROTE; \
                 rm -f {kept} && echo WROTE; \
                 {}; echo x > src/new && echo WORKED",
                way.map_or_else(
                    || "true".to_owned(),
                    |way| format!("ln -sf /tmp/x {way} && echo WROTE")
                )
            ))
            .unwrap();
        saving.join().unwrap();
        let out = stdout(&outcome);
        assert!(
            out.contains("SAVED") && !out.contains("WROTE"),
            "{kept}: {out}"
        );
        assert_eq!(out.contains("WORKED"), kept.contains('/'), "{kept}: {out}");
        assert_eq!(read(&file), "two\n", "{kept}");
        assert!(outcome.protected_paths.is_empty(), "{outcome:?}");
        // The file tools write beside it, wherever it lies.
        lab.patch("beside.md", create("notes\n")).unwrap();
    }
}
