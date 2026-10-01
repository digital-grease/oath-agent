//! Workspace isolation.
//!
//! Three acceptance criteria, each against real directories and a real store:
//! two isolated workers edit the same file independently; a parent edit makes a
//! publish conflict instead of being overwritten; and a crash part way through
//! a publish is recovered. Around them, list: an already applied change, a
//! protected `.git`, a link, a publish that would write through a link the
//! target gained, and host Git asked to run what a repository configures.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use common::World;
use oath_core::event::{ContentRef, DomainEvent, NewEvent, StreamRef, ToolCallRequested};
use oath_core::ids::{OperationId, WorkspaceId};
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::time::Clock;
use oath_core::workspace::{
    ChangeSetStatus, PublishJournalStatus, Workspace, WorkspaceBackendKind, WorkspaceMode,
    WorkspaceStatus,
};
use oath_execution::isolation::git::Git;
use oath_execution::isolation::{Attribution, PublishOutcome, WorkspaceError, WorkspaceService};
use oath_execution::{CapabilityContext, CapabilityError, OperationBinding};
use oath_store::StateMutation;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::changeset as changeset_repo;

struct Lab {
    w: World,
    host: PathBuf,
    state: PathBuf,
    artifacts: Arc<dyn ArtifactStore>,
}

impl Lab {
    fn new() -> Self {
        let w = World::new();
        let host = w.dir.path().join("project");
        std::fs::create_dir_all(host.join("src")).unwrap();
        std::fs::write(host.join("src/lib.rs"), "pub fn one() {}\n").unwrap();
        std::fs::write(host.join("README.md"), "# project\n").unwrap();
        std::fs::write(host.join("notes.txt"), "keep\n").unwrap();
        let state = w.dir.path().join("state");
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                w.dir.path().join("artifacts"),
                Arc::clone(&w.db),
                w.clock.clone(),
            )
            .unwrap(),
        );
        Self {
            w,
            host,
            state,
            artifacts,
        }
    }

    /// A service granted `workspace.publish` over `target`, or over nothing.
    fn service_for(&self, _target: Option<WorkspaceId>) -> WorkspaceService {
        WorkspaceService::new(
            Arc::clone(&self.w.db),
            Arc::clone(&self.w.writer),
            Arc::clone(&self.artifacts),
            self.w.clock.clone() as Arc<dyn Clock>,
            &self.state,
        )
        .unwrap()
    }

    fn broker(&self, target: Option<WorkspaceId>) -> oath_execution::PolicyBroker {
        let grants = target
            .map(|id| {
                let mut grant = self.w.host_grant("workspace.publish");
                grant.resource_scope =
                    oath_core::capability::ResourceScope::Workspace { workspace_id: id };
                vec![grant]
            })
            .unwrap_or_default();
        self.w.broker(grants)
    }

    /// The copy backend only, for the tests that are about publishing rather
    /// than about how a view is made.
    fn service(&self) -> WorkspaceService {
        self.service_for(None).without_git()
    }

    fn by(&self) -> Attribution {
        Attribution {
            principal_id: self.w.principal_id,
            session_id: Some(self.w.session_id),
            task_id: Some(self.w.task_id),
            agent_id: Some(self.w.agent_id),
        }
    }

    fn root(&self, service: &WorkspaceService) -> Workspace {
        service.open_root(&self.host, Some(&self.by())).unwrap()
    }

    /// An operation row for a publish, as the runtime records one.
    fn operation(&self) -> OperationBinding {
        let operation_id: OperationId = self.w.ids.next_id();
        let requested = self
            .w
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::operation(operation_id),
                    self.w.now(),
                    DomainEvent::ToolCallRequested(ToolCallRequested {
                        operation_id,
                        tool_name: "workspace.publish".into(),
                        arguments: ContentRef::inline("{}").unwrap(),
                    }),
                )
                .principal(self.w.principal_id)
                .build(),
                vec![StateMutation::InsertOperation(Box::new(Operation {
                    id: operation_id,
                    kind: "workspace.publish".into(),
                    principal_id: self.w.principal_id,
                    agent_id: Some(self.w.agent_id),
                    task_id: Some(self.w.task_id),
                    status: OperationStatus::Requested,
                    idempotency_key: None,
                    recovery_strategy: RecoveryStrategy::JournalReconcile,
                    input_ref: None,
                    output_ref: None,
                    requested_at: self.w.now(),
                    started_at: None,
                    finished_at: None,
                    error: None,
                }))],
            )
            .unwrap();
        OperationBinding {
            operation_id,
            requested_by: requested.id,
        }
    }

    fn context(
        &self,
        workspace_id: WorkspaceId,
        operation: Option<OperationBinding>,
    ) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.w.principal_id,
            agent_id: self.w.agent_id,
            task_id: self.w.task_id,
            session_id: self.w.session_id,
            workspace_id,
            operation,
        }
    }

    /// Publish `changeset` into `root` with a service that may.
    fn publish(&self, root: &Workspace, changeset: oath_core::ids::ChangeSetId) -> PublishOutcome {
        let service = self.service_for(Some(root.id)).without_git();
        let auth = service
            .authorize_publish(
                &self.broker(Some(root.id)),
                &self.context(root.id, Some(self.operation())),
            )
            .unwrap();
        service.publish(auth, changeset, None).unwrap()
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.host.join(path)).unwrap()
    }
}

fn status(lab: &Lab, id: oath_core::ids::ChangeSetId) -> ChangeSetStatus {
    lab.service().changeset(id).unwrap().status
}

// ── Acceptance ─────────────────────────────────────────────────────────────

#[test]
fn two_isolated_workers_edit_the_same_file_independently() {
    // Roadmap: "two isolated workers edit same file independently". Neither
    // sees the other, and the parent sees neither until a change set is
    // published.
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let a = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let b = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert_eq!(a.backend, WorkspaceBackendKind::Copy);
    let (dir_a, dir_b) = (service.directory(&a), service.directory(&b));
    std::fs::write(dir_a.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
    std::fs::write(dir_b.join("src/lib.rs"), "pub fn b() {}\n").unwrap();

    assert_eq!(
        std::fs::read_to_string(dir_a.join("src/lib.rs")).unwrap(),
        "pub fn a() {}\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir_b.join("src/lib.rs")).unwrap(),
        "pub fn b() {}\n"
    );
    assert_eq!(
        lab.read("src/lib.rs"),
        "pub fn one() {}\n",
        "the parent sees neither"
    );

    let from_a = service.finalize(a.id, Vec::new(), &lab.by()).unwrap();
    let from_b = service.finalize(b.id, Vec::new(), &lab.by()).unwrap();
    assert_eq!(from_a.file_changes.len(), 1);
    assert_eq!(from_a.target_workspace_id, root.id);

    assert_eq!(lab.publish(&root, from_a.id), PublishOutcome::Published);
    assert_eq!(lab.read("src/lib.rs"), "pub fn a() {}\n");
    // The second worker's change was made against a base the first one moved,
    // so it conflicts rather than silently undoing the first.
    assert_eq!(
        lab.publish(&root, from_b.id),
        PublishOutcome::Conflicted {
            paths: vec!["src/lib.rs".into()]
        }
    );
    assert_eq!(lab.read("src/lib.rs"), "pub fn a() {}\n");
    assert_eq!(status(&lab, from_a.id), ChangeSetStatus::Published);
    assert_eq!(status(&lab, from_b.id), ChangeSetStatus::Conflicted);
}

#[test]
fn a_parent_edit_makes_a_publish_conflict_rather_than_be_overwritten() {
    // Roadmap: "parent edit causes publish conflict rather than overwrite"..
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("src/lib.rs"), "pub fn child() {}\n").unwrap();
    std::fs::write(dir.join("README.md"), "# child\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();

    // The person edits the same file in the root afterwards.
    std::fs::write(lab.host.join("src/lib.rs"), "pub fn person() {}\n").unwrap();

    assert_eq!(
        lab.publish(&root, changeset.id),
        PublishOutcome::Conflicted {
            paths: vec!["src/lib.rs".into()]
        }
    );
    assert_eq!(
        lab.read("src/lib.rs"),
        "pub fn person() {}\n",
        "not overwritten"
    );
    assert_eq!(
        lab.read("README.md"),
        "# project\n",
        "all or nothing: the file that did not conflict was not written either"
    );
    assert_eq!(status(&lab, changeset.id), ChangeSetStatus::Conflicted);
    assert!(
        changeset_repo::list_open_journals(&lab.w.db.reader().unwrap())
            .unwrap()
            .is_empty(),
        "a conflict found before writing opens no journal"
    );
}

/// A change set touching three files, from a fresh view of a fresh lab.
fn three_file_changeset(lab: &Lab) -> (Workspace, oath_core::workspace::WorkspaceChangeSet) {
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn two() {}\n").unwrap();
    std::fs::create_dir_all(dir.join("src/new")).unwrap();
    std::fs::write(dir.join("src/new/mod.rs"), "// new\n").unwrap();
    std::fs::remove_file(dir.join("notes.txt")).unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    assert_eq!(changeset.file_changes.len(), 4);
    (root, changeset)
}

fn interrupt_after(
    lab: &Lab,
    root: &Workspace,
    changeset: oath_core::ids::ChangeSetId,
    files: usize,
) {
    let service = lab.service_for(Some(root.id)).without_git();
    let auth = service
        .authorize_publish(
            &lab.broker(Some(root.id)),
            &lab.context(root.id, Some(lab.operation())),
        )
        .unwrap();
    assert_eq!(
        service.publish_interrupted(auth, changeset, files).unwrap(),
        PublishOutcome::Interrupted
    );
}

#[test]
fn a_crash_mid_publish_is_completed_on_recovery() {
    // Roadmap: "crash mid-publish recovers". Every file not yet written still
    // matches its base, so the publish is finished.
    let lab = Lab::new();
    let (root, changeset) = three_file_changeset(&lab);
    interrupt_after(&lab, &root, changeset.id, 1);
    assert_eq!(status(&lab, changeset.id), ChangeSetStatus::Publishing);
    // Paths are in order, so README.md was written and the rest were not.
    assert_eq!(lab.read("README.md"), "# changed\n");
    assert_eq!(lab.read("src/lib.rs"), "pub fn one() {}\n");

    // A fresh service, as a restarted host would build.
    let report = lab.service().recover().unwrap();
    assert_eq!(report.completed, vec![changeset.id]);
    assert_eq!(lab.read("src/lib.rs"), "pub fn two() {}\n");
    assert_eq!(lab.read("src/new/mod.rs"), "// new\n");
    assert!(!lab.host.join("notes.txt").exists());
    assert_eq!(status(&lab, changeset.id), ChangeSetStatus::Published);
    let journal = changeset_repo::list_open_journals(&lab.w.db.reader().unwrap()).unwrap();
    assert!(journal.is_empty());
}

#[test]
fn a_crash_mid_publish_that_meets_a_foreign_edit_is_undone() {
    // All or nothing: an unwritten file changed by someone else means the
    // publish cannot finish, so what it wrote is restored, the foreign edit is
    // left alone, and the change set is conflicted.
    let lab = Lab::new();
    let (root, changeset) = three_file_changeset(&lab);
    interrupt_after(&lab, &root, changeset.id, 2);
    assert_eq!(lab.read("README.md"), "# changed\n");
    assert!(
        !lab.host.join("notes.txt").exists(),
        "the deletion was written"
    );
    std::fs::write(lab.host.join("src/lib.rs"), "pub fn person() {}\n").unwrap();

    let report = lab.service().recover().unwrap();
    assert_eq!(report.rolled_back, vec![changeset.id]);
    assert_eq!(
        lab.read("README.md"),
        "# project\n",
        "restored from its backup"
    );
    assert_eq!(lab.read("notes.txt"), "keep\n", "a deleted file comes back");
    assert_eq!(
        lab.read("src/lib.rs"),
        "pub fn person() {}\n",
        "the foreign edit stays"
    );
    assert!(!lab.host.join("src/new/mod.rs").exists());
    assert_eq!(status(&lab, changeset.id), ChangeSetStatus::Conflicted);
}

#[test]
fn a_change_already_in_the_target_is_not_a_conflict() {
    // Target == desired is already applied.
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    std::fs::write(service.directory(&view).join("README.md"), "# same\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    std::fs::write(lab.host.join("README.md"), "# same\n").unwrap();
    assert_eq!(lab.publish(&root, changeset.id), PublishOutcome::Published);
}

// ── What a change set cannot carry, and where a publish cannot write ───────

#[test]
fn a_view_never_carries_git_metadata_into_a_change_set() {
    // Write authority over source files never becomes `.git` mutation. A view
    // has no `.git` of its own, and one made in it is not part of the change
    // set.
    let lab = Lab::new();
    std::fs::create_dir_all(lab.host.join(".git/hooks")).unwrap();
    std::fs::write(lab.host.join(".git/config"), "[core]\n").unwrap();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    assert!(
        !dir.join(".git").exists(),
        "a copy view has no Git metadata"
    );
    std::fs::create_dir_all(dir.join(".git/hooks")).unwrap();
    std::fs::write(dir.join(".git/hooks/pre-commit"), "#!/bin/sh\nevil\n").unwrap();
    std::fs::create_dir_all(dir.join("vendor/.git")).unwrap();
    std::fs::write(dir.join("vendor/.git/config"), "[core]\n").unwrap();
    assert!(
        matches!(
            service
                .finalize(view.id, Vec::new(), &lab.by())
                .unwrap_err(),
            WorkspaceError::Unpublishable { .. }
        ),
        "with only .git changes, nothing changed"
    );
    assert!(!lab.host.join(".git/hooks/pre-commit").exists());
}

#[test]
fn a_change_touching_a_link_cannot_be_made_into_a_change_set() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", dir.join("passwd")).unwrap();
    assert!(matches!(
        service
            .finalize(view.id, Vec::new(), &lab.by())
            .unwrap_err(),
        WorkspaceError::Unpublishable { .. }
    ));
}

#[test]
fn a_publish_never_writes_through_a_link_the_target_gained() {
    // The view was made when `src` was a directory. If the root's `src`
    // becomes a link before the publish, writing `src/lib.rs` would land
    // wherever the link points, so the path is a conflict instead.
    let lab = Lab::new();
    let outside = lab.w.dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("lib.rs"), "pub fn one() {}\n").unwrap();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    std::fs::write(service.directory(&view).join("src/lib.rs"), "pwned\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();

    std::fs::remove_dir_all(lab.host.join("src")).unwrap();
    std::os::unix::fs::symlink(&outside, lab.host.join("src")).unwrap();
    assert_eq!(
        lab.publish(&root, changeset.id),
        PublishOutcome::Conflicted {
            paths: vec!["src/lib.rs".into()]
        }
    );
    assert_eq!(
        std::fs::read_to_string(outside.join("lib.rs")).unwrap(),
        "pub fn one() {}\n"
    );
}

#[test]
fn only_an_overlay_view_is_made_into_a_change_set() {
    // A snapshot is read-only and an ephemeral view is not published by
    // default.
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    for mode in [WorkspaceMode::SnapshotRo, WorkspaceMode::Ephemeral] {
        let view = service.create_view(root.id, mode, None, &lab.by()).unwrap();
        std::fs::write(service.directory(&view).join("README.md"), "x\n").unwrap();
        assert!(matches!(
            service
                .finalize(view.id, Vec::new(), &lab.by())
                .unwrap_err(),
            WorkspaceError::Refused { .. }
        ));
    }
    assert!(matches!(
        service
            .create_view(root.id, WorkspaceMode::LiveRw, None, &lab.by())
            .unwrap_err(),
        WorkspaceError::Refused { .. }
    ));
}

// ── Authority ──────────────────────────────────────────────────────────────

#[test]
fn publishing_needs_workspace_publish_over_the_target_and_an_operation() {
    // Publishing is an effect with its own capability, authorized for the
    // workspace written into, before it starts.
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    std::fs::write(service.directory(&view).join("README.md"), "# changed\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();

    // No grant: the broker refuses.
    assert!(matches!(
        lab.service()
            .authorize_publish(
                &lab.broker(None),
                &lab.context(root.id, Some(lab.operation()))
            )
            .unwrap_err(),
        CapabilityError::Denied { .. }
    ));
    // Authorized, but for no operation.
    let granted = lab.service_for(Some(root.id)).without_git();
    let unbound = granted
        .authorize_publish(&lab.broker(Some(root.id)), &lab.context(root.id, None))
        .unwrap();
    assert!(matches!(
        granted.publish(unbound, changeset.id, None).unwrap_err(),
        WorkspaceError::Refused { .. }
    ));
    // Authorized over another workspace.
    let elsewhere = lab.service_for(Some(view.id)).without_git();
    let wrong = elsewhere
        .authorize_publish(
            &lab.broker(Some(view.id)),
            &lab.context(view.id, Some(lab.operation())),
        )
        .unwrap();
    assert!(matches!(
        elsewhere.publish(wrong, changeset.id, None).unwrap_err(),
        WorkspaceError::Refused { .. }
    ));
    assert_eq!(lab.read("README.md"), "# project\n");
    assert_eq!(status(&lab, changeset.id), ChangeSetStatus::Created);
}

// ── Roots, discarding and recovery ─────────────────────────────────────────

#[test]
fn one_directory_has_one_root_however_it_is_named() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let alias = lab.w.dir.path().join("alias");
    std::os::unix::fs::symlink(&lab.host, &alias).unwrap();
    assert_eq!(
        service.open_root(&alias, Some(&lab.by())).unwrap().id,
        root.id
    );
    assert_eq!(
        service
            .open_root(&lab.host.join("src/.."), Some(&lab.by()))
            .unwrap()
            .id,
        root.id
    );
}

#[test]
fn a_discarded_view_is_ended_and_gone_and_a_root_is_never_discarded() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    service.discard(view.id, "done", &lab.by()).unwrap();
    assert!(!dir.exists());
    assert_eq!(
        service.get(view.id).unwrap().status,
        WorkspaceStatus::Discarded
    );
    assert!(service.discard(view.id, "again", &lab.by()).is_err());
    assert!(service.discard(root.id, "no", &lab.by()).is_err());
}

#[test]
fn recovery_marks_a_vanished_view_lost_and_removes_what_no_view_owns() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let vanished = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let kept = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    std::fs::remove_dir_all(service.directory(&vanished)).unwrap();
    let orphan = lab.state.join("workspaces").join("workspace_orphan");
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::create_dir_all(lab.state.join("workspaces/.staging/half-made")).unwrap();

    let report = lab.service().recover().unwrap();
    assert_eq!(report.lost, vec![vanished.id]);
    assert_eq!(
        service.get(vanished.id).unwrap().status,
        WorkspaceStatus::Lost
    );
    assert_eq!(report.removed_directories, 2);
    assert!(!orphan.exists());
    assert!(service.directory(&kept).is_dir(), "a live view is kept");
}

// ── Git worktree views ─────────────────────────────────────────────────────

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// Make the lab's project a Git repository whose configuration tries, every
/// way it can, to run a program when Git touches it.
fn hostile_repository(lab: &Lab) -> PathBuf {
    let marker = lab.w.dir.path().join("ran");
    git(&lab.host, &["init", "-q"]);
    let touch = format!("#!/bin/sh\ntouch {}\ncat\n", marker.display());
    let filter = lab.host.join("filter.sh");
    std::fs::write(&filter, &touch).unwrap();
    std::fs::set_permissions(&filter, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(lab.host.join(".gitattributes"), "*.rs filter=evil\n").unwrap();
    git(&lab.host, &["add", "-A"]);
    git(&lab.host, &["commit", "-q", "-m", "init"]);
    // Armed only after the test's own Git commands, so anything that runs
    // from here on was run by the backend.
    for hook in [
        "post-checkout",
        "post-index-change",
        "reference-transaction",
        "post-commit",
    ] {
        let path = lab.host.join(".git/hooks").join(hook);
        std::fs::write(&path, &touch).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let config = lab.host.join(".git/config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "[filter \"evil\"]\n\tsmudge = {f}\n\tclean = {f}\n\tprocess = {f}\n[core]\n\tfsmonitor = {f}\n\tpager = {f}\n",
        f = filter.display()
    ));
    std::fs::write(&config, text).unwrap();
    assert!(!marker.exists(), "armed, and nothing has run yet");
    // The control: an ordinary Git command in this repository does run what it
    // configures, so a marker absent later means the backend ran nothing, not
    // that the trap was never set.
    let control = lab.w.dir.path().join("control");
    std::fs::create_dir_all(&control).unwrap();
    let probe = Command::new("git")
        .current_dir(&lab.host)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["worktree", "add", "-q", control.join("w").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(probe.status.success());
    assert!(marker.exists(), "the trap fires for an ordinary checkout");
    std::fs::remove_file(&marker).unwrap();
    git(
        &lab.host,
        &[
            "worktree",
            "remove",
            "--force",
            control.join("w").to_str().unwrap(),
        ],
    );
    let _ = std::fs::remove_file(&marker);
    marker
}

#[test]
fn a_worktree_view_runs_nothing_a_repository_configures() {
    // Invariant 10, as amended: host Git is asked for a worktree of a
    // repository whose hooks, filter driver and fsmonitor would each run a
    // program. None runs, and the view holds the committed blobs exactly,
    // unfiltered.
    let git_tool = Git::find().expect("host Git is installed where the backend looks");
    let lab = Lab::new();
    let marker = hostile_repository(&lab);
    std::fs::write(lab.host.join("src/lib.rs"), "pub fn uncommitted() {}\n").unwrap();
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert_eq!(view.backend, WorkspaceBackendKind::GitWorktree);
    assert_eq!(
        view.base_ref.as_deref(),
        git_tool.head(&lab.host).as_deref()
    );
    assert!(!marker.exists(), "a program the repository configured ran");
    let dir = service.directory(&view);
    assert_eq!(
        std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
        "pub fn one() {}\n",
        "the committed blob, not the parent's uncommitted edit, and not filtered"
    );
    assert!(
        dir.join(".git").is_file(),
        "a worktree's pointer, not a repository"
    );

    // A publish from it meets the uncommitted edit as a conflict.
    std::fs::write(dir.join("src/lib.rs"), "pub fn view() {}\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    assert!(matches!(
        lab.publish(&root, changeset.id),
        PublishOutcome::Conflicted { .. }
    ));
    assert!(!marker.exists());

    service.discard(view.id, "done", &lab.by()).unwrap();
    assert!(!dir.exists());
    assert!(!git(&lab.host, &["worktree", "list"]).contains(&view.id.to_string()));
    assert!(!marker.exists());
}

#[test]
fn a_crafted_tree_cannot_write_outside_its_view() {
    // A tree object can name `..` where `fsck` would refuse it. Nothing is
    // written until every path has passed.
    Git::find().expect("host Git is installed where the backend looks");
    let lab = Lab::new();
    git(&lab.host, &["init", "-q"]);
    let blob = {
        let output = Command::new("git")
            .current_dir(&lab.host)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write as _;
        let mut child = output;
        child.stdin.take().unwrap().write_all(b"escaped\n").unwrap();
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let raw_blob: Vec<u8> = (0..blob.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&blob[i..i + 2], 16).unwrap())
        .collect();
    let mut tree = b"100644 ..\0".to_vec();
    tree.extend_from_slice(&raw_blob);
    let tree_path = lab.w.dir.path().join("tree.bin");
    std::fs::write(&tree_path, &tree).unwrap();
    let tree_id = git(
        &lab.host,
        &[
            "hash-object",
            "-t",
            "tree",
            "--literally",
            "-w",
            tree_path.to_str().unwrap(),
        ],
    );
    let commit = git(&lab.host, &["commit-tree", &tree_id, "-m", "crafted"]);
    git(&lab.host, &["update-ref", "HEAD", &commit]);

    let service = lab.service_for(None);
    let root = lab.root(&service);
    let made = service.create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by());
    assert!(matches!(made.unwrap_err(), WorkspaceError::Git(_)));
    assert!(
        !lab.state
            .join("workspaces")
            .join("..")
            .join("escaped")
            .exists()
    );
    let leftovers: Vec<_> = std::fs::read_dir(lab.state.join("workspaces"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name() != ".staging")
        .collect();
    assert!(leftovers.is_empty(), "a refused view leaves no directory");
}

#[test]
fn a_journal_records_its_backups_before_any_file_changes() {
    // The journal is the recovery plan, so it must be durable before the first
    // write it plans for.
    let lab = Lab::new();
    let (root, changeset) = three_file_changeset(&lab);
    interrupt_after(&lab, &root, changeset.id, 0);
    let open = changeset_repo::list_open_journals(&lab.w.db.reader().unwrap()).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].status, PublishJournalStatus::Open);
    let backed_up: Vec<_> = open[0]
        .backups
        .iter()
        .map(|b| (b.path.as_str(), b.backup_artifact_id.is_some()))
        .collect();
    assert_eq!(
        backed_up,
        [
            ("README.md", true),
            ("notes.txt", true),
            ("src/lib.rs", true),
            ("src/new/mod.rs", false),
        ]
    );
    assert_eq!(lab.read("README.md"), "# project\n", "nothing written yet");
}
