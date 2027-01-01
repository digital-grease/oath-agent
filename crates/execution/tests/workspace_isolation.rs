//! Workspace isolation.
//!
//! Three behaviours, each against real directories and a real store: two
//! isolated workers edit the same file independently; a parent edit makes a
//! publish conflict instead of being overwritten; and a crash part way through
//! a publish is recovered. Around them: an already applied change, a protected
//! `.git`, a link, a publish that would write through a link the
//! target gained, and host Git asked to run what a repository configures.

use crate::common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use common::World;
use oath_core::event::{
    ContentRef, DomainEvent, NewEvent, OperationAuthorized, StreamRef, ToolCallRequested,
};
use oath_core::ids::{EventId, OperationId, WorkspaceId};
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

    /// A broker under which `target`, if any, may be published into.
    ///
    /// Every publish is asked about by the host's built-in rule, which no grant
    /// the host configures answers, so the person has said "always" for the
    /// target: the standing answer that waives the question, made the way a
    /// person makes it.
    fn broker(&self, target: Option<WorkspaceId>) -> oath_execution::PolicyBroker {
        if let Some(id) = target {
            let desk = oath_execution::ApprovalDesk::new(
                Arc::clone(&self.w.db),
                Arc::clone(&self.w.writer),
                self.w.clock.clone() as Arc<dyn Clock>,
            );
            let mut request = self.w.request("workspace.publish");
            request.workspace_id = Some(id);
            request.resource_scope =
                oath_core::capability::ResourceScope::Workspace { workspace_id: id };
            let asked = desk
                .raise(
                    &request,
                    None,
                    "publish into this workspace",
                    oath_core::capability::ApprovalRisk::Unknown,
                )
                .unwrap();
            desk.resolve(
                asked.id,
                oath_core::capability::ApprovalResolution::AllowedPolicy,
                self.w.principal_id,
            )
            .unwrap();
        }
        self.w.broker(Vec::new())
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
                        place: None,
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
                    dispatched_at: None,
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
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

    /// Journal `operation.authorized` for `authorization`, as the runtime
    /// does before an effect starts, and return its event: what a publish names
    /// as its cause.
    fn journal_authorized(&self, authorization: &oath_execution::Authorization) -> EventId {
        let binding = authorization
            .context()
            .operation
            .expect("bound to an operation");
        self.w
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::operation(binding.operation_id),
                    self.w.now(),
                    DomainEvent::OperationAuthorized(OperationAuthorized {
                        operation_id: binding.operation_id,
                        capabilities: authorization.capabilities(),
                        grant_ids: authorization.grant_ids(),
                    }),
                )
                .principal(self.w.principal_id)
                .caused_by(binding.requested_by)
                .build(),
                vec![StateMutation::SetOperationStatus {
                    operation_id: binding.operation_id,
                    status: OperationStatus::Authorized,
                    error: None,
                }],
            )
            .unwrap()
            .id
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
        let authorized = self.journal_authorized(&auth);
        service.publish(auth, changeset, authorized).unwrap()
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.host.join(path)).unwrap()
    }

    /// What [`Lab::publish`] runs, made ready here: a service, its
    /// authorization and the event that journaled it, for another thread to
    /// publish with.
    fn ready_to_publish(
        &self,
        root: &Workspace,
    ) -> (WorkspaceService, oath_execution::Authorization, EventId) {
        let service = self.service_for(Some(root.id)).without_git();
        let auth = service
            .authorize_publish(
                &self.broker(Some(root.id)),
                &self.context(root.id, Some(self.operation())),
            )
            .unwrap();
        let authorized = self.journal_authorized(&auth);
        (service, auth, authorized)
    }
}

fn status(lab: &Lab, id: oath_core::ids::ChangeSetId) -> ChangeSetStatus {
    lab.service().changeset(id).unwrap().status
}

// ── Acceptance ─────────────────────────────────────────────────────────────

#[test]
fn two_isolated_workers_edit_the_same_file_independently() {
    // Two isolated workers edit the same file independently: neither sees
    // the other, and the parent sees neither until a change set is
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
    // A parent's edit makes a publish conflict rather than be overwritten.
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
    let authorized = lab.journal_authorized(&auth);
    assert_eq!(
        service
            .publish_interrupted(auth, changeset, authorized, files)
            .unwrap(),
        PublishOutcome::Interrupted
    );
}

#[test]
fn a_crash_mid_publish_is_completed_on_recovery() {
    // A crash mid-publish recovers: every file not yet written still
    // matches its base, so the publish is finished.
    let lab = Lab::new();
    let (root, changeset) = three_file_changeset(&lab);
    interrupt_after(&lab, &root, changeset.id, 2);
    assert_eq!(status(&lab, changeset.id), ChangeSetStatus::Publishing);
    // Deletions first, then writes in path order: notes.txt was removed and
    // README.md written, and the rest were not.
    assert!(!lab.host.join("notes.txt").exists());
    assert_eq!(lab.read("README.md"), "# changed\n");
    assert_eq!(lab.read("src/lib.rs"), "pub fn one() {}\n");

    // A fresh service, as a restarted host would build.
    let report = lab
        .service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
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

    let report = lab
        .service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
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
fn a_view_never_carries_git_metadata_or_policy_into_a_change_set() {
    // Write authority over source files never becomes `.git` mutation. A view
    // has no `.git` of its own, and one made in it is not part of the change
    // set, in any case. `.oath`, which holds the root's policy files, is
    // protected alike.
    let lab = Lab::new();
    std::fs::create_dir_all(lab.host.join(".git/hooks")).unwrap();
    std::fs::write(lab.host.join(".git/config"), "[core]\n").unwrap();
    std::fs::create_dir_all(lab.host.join(".oath/policies")).unwrap();
    std::fs::write(lab.host.join(".oath/policies/deny.toml"), "x\n").unwrap();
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
    assert!(!dir.join(".oath").exists(), "a view has no policy files");
    std::fs::create_dir_all(dir.join(".GIT/hooks")).unwrap();
    std::fs::write(dir.join(".GIT/hooks/post-checkout"), "evil\n").unwrap();
    std::fs::create_dir_all(dir.join(".oath/policies")).unwrap();
    std::fs::write(dir.join(".oath/policies/allow.toml"), "allow\n").unwrap();
    std::fs::create_dir_all(dir.join("Oath~1")).unwrap();
    std::fs::write(dir.join("Oath~1/allow.toml"), "allow\n").unwrap();
    assert!(
        matches!(
            service
                .finalize(view.id, Vec::new(), &lab.by())
                .unwrap_err(),
            WorkspaceError::Unpublishable { .. }
        ),
        "with only .git and .oath changes, nothing changed"
    );
    assert!(!lab.host.join(".git/hooks/pre-commit").exists());
    assert!(!lab.host.join(".oath/policies/allow.toml").exists());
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
    let ephemeral = service
        .create_view(root.id, WorkspaceMode::Ephemeral, None, &lab.by())
        .unwrap();
    std::fs::write(service.directory(&ephemeral).join("README.md"), "x\n").unwrap();
    assert!(matches!(
        service
            .finalize(ephemeral.id, Vec::new(), &lab.by())
            .unwrap_err(),
        WorkspaceError::Refused { .. }
    ));
    let snapshot = service
        .create_view(root.id, WorkspaceMode::SnapshotRo, None, &lab.by())
        .unwrap();
    assert!(matches!(
        service
            .finalize(snapshot.id, Vec::new(), &lab.by())
            .unwrap_err(),
        WorkspaceError::Refused { .. }
    ));
    assert!(matches!(
        service
            .create_view(root.id, WorkspaceMode::LiveRw, None, &lab.by())
            .unwrap_err(),
        WorkspaceError::Refused { .. }
    ));
}

#[test]
fn a_snapshot_view_is_read_only_on_disk_and_still_discarded() {
    // "no writes" is enforced, not assumed. Its files and directories have no
    // write bits, so neither a change to a file nor a new file lands, and a
    // discard still removes it.
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::SnapshotRo, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    for path in [dir.clone(), dir.join("src"), dir.join("src/lib.rs")] {
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o222, 0, "{} is writable", path.display());
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
        "pub fn one() {}\n",
        "still readable"
    );
    // The superuser ignores permission bits, so the writes are only expected
    // to fail for anyone else.
    if !rustix::process::geteuid().is_root() {
        assert!(std::fs::write(dir.join("README.md"), "x\n").is_err());
        assert!(std::fs::write(dir.join("src/new.rs"), "x\n").is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("README.md")).unwrap(),
            "# project\n"
        );
    }

    service.discard(view.id, "done", &lab.by()).unwrap();
    assert!(!dir.exists(), "a read-only view is still removed");
}

#[test]
fn recovery_removes_a_read_only_view_no_record_owns() {
    // A host that stopped after making a snapshot read-only and before
    // recording it leaves a directory recovery must still be able to remove.
    let lab = Lab::new();
    let orphan = lab.state.join("workspaces").join("workspace_orphan");
    std::fs::create_dir_all(orphan.join("src")).unwrap();
    std::fs::write(orphan.join("src/lib.rs"), "x").unwrap();
    for path in [
        orphan.join("src/lib.rs"),
        orphan.join("src"),
        orphan.clone(),
    ] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    let report = lab
        .service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
    assert_eq!(report.removed_directories, 1);
    assert!(!orphan.exists());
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

    // No answer yet: every publish is asked about.
    assert!(matches!(
        lab.service()
            .authorize_publish(
                &lab.broker(None),
                &lab.context(root.id, Some(lab.operation()))
            )
            .unwrap_err(),
        CapabilityError::ApprovalRequired { .. }
    ));
    // Authorized, but for no operation.
    let granted = lab.service_for(Some(root.id)).without_git();
    let unbound = granted
        .authorize_publish(&lab.broker(Some(root.id)), &lab.context(root.id, None))
        .unwrap();
    let some_event = lab.operation().requested_by;
    assert!(matches!(
        granted
            .publish(unbound, changeset.id, some_event)
            .unwrap_err(),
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
    let authorized = lab.journal_authorized(&wrong);
    assert!(matches!(
        elsewhere
            .publish(wrong, changeset.id, authorized)
            .unwrap_err(),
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

    let report = lab
        .service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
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
    // Repository text never runs on the host: host Git is asked for a
    // worktree of a repository whose hooks, filter driver and fsmonitor would
    // each run a program. None runs, and the view holds the folder as it is,
    // what is not committed among it.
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
        "pub fn uncommitted() {}\n",
        "what its person has not committed is there to be worked on"
    );
    assert!(
        dir.join(".git").is_file(),
        "a worktree's pointer, not a repository"
    );

    // A publish from it meets an edit made since as a conflict.
    std::fs::write(dir.join("src/lib.rs"), "pub fn view() {}\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    std::fs::write(lab.host.join("src/lib.rs"), "pub fn since() {}\n").unwrap();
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

// ── Hardening ──────────────────────────────────

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn open_journals(lab: &Lab) -> usize {
    changeset_repo::list_open_journals(&lab.w.db.reader().unwrap())
        .unwrap()
        .len()
}

/// Make `dir` a repository with one commit of everything in it.
fn committed(dir: &Path) {
    git(dir, &["init", "-q"]);
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", "init"]);
}

fn registrations(repo: &Path) -> String {
    git(repo, &["worktree", "list", "--porcelain"])
}

#[test]
fn a_partial_clone_never_fetches_so_no_remote_it_names_runs() {
    // A repository that calls itself a partial clone, with an object missing,
    // makes `cat-file` fetch from its promisor remote, and the remote's URL or
    // upload program is a program the repository names. Host Git never fetches,
    // whatever `protocol.*` the repository allows.
    Git::find().expect("host Git is installed where the backend looks");
    for variant in ["ext", "upload-pack"] {
        let lab = Lab::new();
        let marker = lab.w.dir.path().join("ran");
        committed(&lab.host);
        let blob = git(&lab.host, &["rev-parse", "HEAD:src/lib.rs"]);
        std::fs::remove_file(
            lab.host
                .join(".git/objects")
                .join(&blob[..2])
                .join(&blob[2..]),
        )
        .unwrap();
        git(&lab.host, &["config", "core.repositoryformatversion", "1"]);
        git(&lab.host, &["config", "extensions.partialClone", "origin"]);
        git(&lab.host, &["config", "remote.origin.promisor", "true"]);
        if variant == "ext" {
            let url = format!("ext::sh -c touch% {}", marker.display());
            git(&lab.host, &["config", "remote.origin.url", &url]);
            git(&lab.host, &["config", "protocol.ext.allow", "always"]);
        } else {
            let other = lab.w.dir.path().join("other");
            std::fs::create_dir_all(&other).unwrap();
            git(&other, &["init", "-q", "--bare"]);
            git(
                &lab.host,
                &["config", "remote.origin.url", other.to_str().unwrap()],
            );
            let upload = format!("touch {}; git-upload-pack", marker.display());
            git(&lab.host, &["config", "remote.origin.uploadpack", &upload]);
            git(&lab.host, &["config", "protocol.file.allow", "always"]);
        }
        // The control: an ordinary read of the missing object does run it.
        let _ = Command::new("git")
            .current_dir(&lab.host)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(["cat-file", "-p", &blob])
            .output()
            .unwrap();
        assert!(
            marker.exists(),
            "{variant}: the trap fires for ordinary Git"
        );
        std::fs::remove_file(&marker).unwrap();

        // A view needs no file's object, and so is made without it.
        let service = lab.service_for(None);
        let root = lab.root(&service);
        let view = service
            .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
            .unwrap();
        service.discard(view.id, "done", &lab.by()).unwrap();
        assert!(!marker.exists(), "{variant}: a view fetched");

        // It needs the commit's list of paths, and is refused without it.
        let tree = git(&lab.host, &["rev-parse", "HEAD^{tree}"]);
        std::fs::remove_file(
            lab.host
                .join(".git/objects")
                .join(&tree[..2])
                .join(&tree[2..]),
        )
        .unwrap();
        let made = service.create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by());
        assert!(
            matches!(made, Err(WorkspaceError::Git(_))),
            "{variant}: {made:?}"
        );
        assert!(
            !marker.exists(),
            "{variant}: a remote the repository named ran"
        );
        assert_eq!(
            registrations(&lab.host).matches("worktree ").count(),
            1,
            "{variant}: the failed view's registration is gone"
        );
    }
}

#[test]
fn a_root_inside_another_repository_is_copied_not_taken_for_it() {
    // An empty `.git`, which the sandbox leaves in a root that is not a
    // repository, does not make host Git use the repository around the root.
    Git::find().expect("host Git is installed where the backend looks");
    let lab = Lab::new();
    let outer = lab.w.dir.path();
    std::fs::write(outer.join("outside-secret.txt"), "secret\n").unwrap();
    git(outer, &["init", "-q"]);
    git(outer, &["add", "outside-secret.txt"]);
    git(outer, &["commit", "-q", "-m", "outer"]);
    std::fs::create_dir_all(lab.host.join(".git")).unwrap();

    let service = lab.service_for(None);
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert_eq!(view.backend, WorkspaceBackendKind::Copy);
    let dir = service.directory(&view);
    assert!(!dir.join("outside-secret.txt").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
        "pub fn one() {}\n",
        "the root's own files"
    );
    assert_eq!(
        registrations(outer).matches("worktree ").count(),
        1,
        "nothing registered in the repository around the root"
    );
}

#[test]
fn discarding_a_view_never_forgets_the_persons_own_worktrees() {
    // A view's registration is removed exactly. `git worktree prune` would also
    // forget a worktree of the person's whose directory is only missing for
    // now, on a drive that is not mounted.
    Git::find().expect("host Git is installed where the backend looks");
    let lab = Lab::new();
    committed(&lab.host);
    let feature = lab.w.dir.path().join("feature");
    git(
        &lab.host,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            feature.to_str().unwrap(),
        ],
    );
    std::fs::rename(&feature, lab.w.dir.path().join("unmounted")).unwrap();

    let service = lab.service_for(None);
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert_eq!(view.backend, WorkspaceBackendKind::GitWorktree);
    let dir = service.directory(&view);
    service.discard(view.id, "done", &lab.by()).unwrap();

    let listed = registrations(&lab.host);
    assert!(listed.contains("feature"), "{listed}");
    assert!(!listed.contains(&view.id.to_string()), "{listed}");
    assert!(!dir.exists());
}

#[test]
fn recovery_removes_the_registration_of_a_worktree_no_record_owns_or_whose_directory_is_lost() {
    // A worktree view is made at its final path, so a host that stopped before
    // recording it leaves a registration; and a lost view's registration names
    // a directory that will never come back.
    Git::find().expect("host Git is installed where the backend looks");
    let lab = Lab::new();
    committed(&lab.host);
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let lost = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert_eq!(lost.backend, WorkspaceBackendKind::GitWorktree);
    std::fs::remove_dir_all(service.directory(&lost)).unwrap();
    let orphan = lab.state.join("workspaces").join("workspace_orphan");
    git(
        &lab.host,
        &[
            "worktree",
            "add",
            "-q",
            "--no-checkout",
            "--detach",
            orphan.to_str().unwrap(),
        ],
    );
    assert_eq!(registrations(&lab.host).matches("worktree ").count(), 3);

    let report = lab
        .service_for(None)
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
    assert_eq!(report.lost, vec![lost.id]);
    assert_eq!(report.removed_directories, 1);
    assert!(!orphan.exists());
    let listed = registrations(&lab.host);
    assert_eq!(listed.matches("worktree ").count(), 1, "{listed}");
}

#[test]
fn a_change_set_may_turn_a_directory_into_a_file_and_a_file_into_a_directory() {
    // Deletions come first, so a directory the change set empties is where a
    // file may go, and a file it deletes is where a directory may. Before, the
    // first wedged the publish and every later recovery, and the second always
    // conflicted.
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::remove_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src"), "now a file\n").unwrap();
    std::fs::remove_file(dir.join("notes.txt")).unwrap();
    std::fs::create_dir_all(dir.join("notes.txt")).unwrap();
    std::fs::write(dir.join("notes.txt/a"), "now a directory\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();

    assert_eq!(lab.publish(&root, changeset.id), PublishOutcome::Published);
    assert_eq!(lab.read("src"), "now a file\n");
    assert_eq!(lab.read("notes.txt/a"), "now a directory\n");
    assert_eq!(open_journals(&lab), 0);
    assert!(
        lab.service()
            .recover(&oath_store::DeferredCause::none())
            .unwrap()
            .completed
            .is_empty()
    );
}

#[test]
fn a_directory_holding_someone_elses_file_is_a_conflict_not_a_wedge() {
    // V2's probe, from the person's side: the change set turns `src` into a
    // file, and the person has meanwhile added a file to `src`. That
    // directory is not the change set's to remove, so the publish conflicts
    // before anything is written, and recovery has nothing to do.
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    std::fs::remove_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src"), "now a file\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    std::fs::write(lab.host.join("src/person.rs"), "mine\n").unwrap();

    assert_eq!(
        lab.publish(&root, changeset.id),
        PublishOutcome::Conflicted {
            paths: vec!["src".to_owned()]
        }
    );
    assert_eq!(lab.read("README.md"), "# project\n");
    assert_eq!(lab.read("src/person.rs"), "mine\n");
    assert_eq!(open_journals(&lab), 0);
    lab.service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
}

#[test]
fn a_write_that_fails_mid_publish_is_undone_at_once_and_leaves_no_journal_open() {
    // A failed write is undone where it failed, not left for a recovery that
    // would meet the same failure at every start.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn two() {}\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    // README.md is written first; then `src` refuses the temporary file.
    chmod(&lab.host.join("src"), 0o555);
    let outcome = lab.publish(&root, changeset.id);
    chmod(&lab.host.join("src"), 0o755);

    assert_eq!(
        outcome,
        PublishOutcome::Conflicted {
            paths: vec!["src/lib.rs".to_owned()]
        }
    );
    assert_eq!(lab.read("README.md"), "# project\n", "undone");
    assert_eq!(lab.read("src/lib.rs"), "pub fn one() {}\n");
    assert_eq!(status(&lab, changeset.id), ChangeSetStatus::Conflicted);
    assert_eq!(open_journals(&lab), 0);
    let report = lab
        .service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
    assert!(report.completed.is_empty() && report.rolled_back.is_empty());
}

#[test]
fn a_publish_keeps_the_targets_permissions_and_changes_only_what_the_change_set_changed() {
    // A person's 0600 file stays 0600, a `chmod +x` the person made after the
    // view was taken is kept, and an executable bit the change set set is set.
    let lab = Lab::new();
    std::fs::write(lab.host.join("private.conf"), "KEY=1\n").unwrap();
    chmod(&lab.host.join("private.conf"), 0o600);
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("private.conf"), "KEY=2\n").unwrap();
    std::fs::write(dir.join("notes.txt"), "changed\n").unwrap();
    chmod(&dir.join("README.md"), 0o755);
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    chmod(&lab.host.join("notes.txt"), 0o744);

    assert_eq!(lab.publish(&root, changeset.id), PublishOutcome::Published);
    assert_eq!(lab.read("private.conf"), "KEY=2\n");
    assert_eq!(mode(&lab.host.join("private.conf")), 0o600);
    assert_eq!(lab.read("notes.txt"), "changed\n");
    assert_eq!(mode(&lab.host.join("notes.txt")), 0o744, "the person's +x");
    assert_eq!(lab.read("README.md"), "# project\n");
    assert_eq!(
        mode(&lab.host.join("README.md")) & 0o111,
        0o111,
        "the change set's +x"
    );
}

#[test]
fn a_rollback_restores_each_file_with_the_permissions_it_had() {
    // A backup records its file's mode, so undoing a publish restores the file
    // as it was, not only its content.
    let lab = Lab::new();
    std::fs::write(lab.host.join("run.sh"), "#!/bin/sh\n").unwrap();
    chmod(&lab.host.join("run.sh"), 0o750);
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    std::fs::write(dir.join("run.sh"), "#!/bin/sh\necho changed\n").unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn two() {}\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    interrupt_after(&lab, &root, changeset.id, 2);
    assert_eq!(lab.read("run.sh"), "#!/bin/sh\necho changed\n");
    std::fs::write(lab.host.join("src/lib.rs"), "pub fn person() {}\n").unwrap();

    let report = lab
        .service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
    assert_eq!(report.rolled_back, vec![changeset.id]);
    assert_eq!(lab.read("run.sh"), "#!/bin/sh\n");
    assert_eq!(mode(&lab.host.join("run.sh")), 0o750);
}

#[test]
fn a_crashed_publishs_temporary_files_are_removed_and_a_long_name_publishes() {
    // R1-7, R2-2: a temporary file is named for the attempt, not for the file,
    // so a 250-byte name is not made too long to create; one a crashed host
    // left beside a journaled path is removed when that journal is reconciled.
    let lab = Lab::new();
    let long = "n".repeat(250);
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join(&long), "long\n").unwrap();
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn two() {}\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    interrupt_after(&lab, &root, changeset.id, 1);
    let stale = [
        lab.host.join(".oath-publish.1.0"),
        lab.host.join("src/.oath-publish.99999.7"),
    ];
    for path in &stale {
        std::fs::write(path, "half").unwrap();
    }

    let report = lab
        .service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
    assert_eq!(report.completed, vec![changeset.id]);
    assert_eq!(lab.read(&long), "long\n");
    assert_eq!(lab.read("src/lib.rs"), "pub fn two() {}\n");
    for path in &stale {
        assert!(!path.exists(), "{} was left", path.display());
    }
}

#[test]
fn every_event_of_a_publish_names_its_authorization_its_target_and_one_correlation() {
    // R3-1: `changeset.publish.started` is caused by the `operation.authorized`
    // the publish was given. R3-2: a publish is found from its target by its
    // correlation.
    use oath_store::{EventQuery, EventStore as _, SqliteEventStore};
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    std::fs::write(service.directory(&view).join("README.md"), "# changed\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    let publisher = lab.service_for(Some(root.id)).without_git();
    let auth = publisher
        .authorize_publish(
            &lab.broker(Some(root.id)),
            &lab.context(root.id, Some(lab.operation())),
        )
        .unwrap();
    let authorized = lab.journal_authorized(&auth);
    assert_eq!(
        publisher.publish(auth, changeset.id, authorized).unwrap(),
        PublishOutcome::Published
    );

    let events = SqliteEventStore::from_writer(&lab.w.writer)
        .read(&EventQuery::for_stream(StreamRef::workspace(view.id)))
        .unwrap();
    let publish: Vec<_> = events
        .iter()
        .filter(|e| e.event_type.as_str().starts_with("changeset.publish"))
        .collect();
    assert_eq!(publish.len(), 2, "started and published");
    let correlation = publish[0].correlation_id.expect("correlated");
    for event in &publish {
        assert_eq!(event.correlation_id, Some(correlation));
        assert_eq!(event.workspace_id, Some(root.id), "names its target");
    }
    assert_eq!(publish[0].causation_id, Some(authorized));
    let journal = changeset_repo::get_journal(
        &lab.w.db.reader().unwrap(),
        oath_core::ids::PublishJournalId::from_uuid(correlation.as_uuid()),
    )
    .unwrap()
    .expect("the correlation is the journal's identity");
    assert_eq!(journal.changeset_id, changeset.id);
}

#[test]
fn recovery_marks_a_view_corrupt_only_for_a_manifest_that_is_gone_and_never_deletes_its_files() {
    // R2-8: an unreadable artifact store says nothing about a view's manifest,
    // so the view is left for the next start with its edits intact. A manifest
    // that is gone makes the view CORRUPT, and its files stay.
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("src/lib.rs"), "pub fn unfinalized() {}\n").unwrap();
    let artifacts = lab.w.dir.path().join("artifacts");

    if !rustix::process::geteuid().is_root() {
        let before = mode(&artifacts);
        chmod(&artifacts, 0o000);
        let report = lab.service().recover(&oath_store::DeferredCause::none());
        chmod(&artifacts, before);
        let report = report.unwrap();
        assert_eq!(report.unverified, vec![view.id]);
        assert!(report.corrupt.is_empty());
        assert_eq!(service.get(view.id).unwrap().status, WorkspaceStatus::Ready);
        assert_eq!(
            std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
            "pub fn unfinalized() {}\n"
        );
    }

    remove_files_under(&artifacts);
    let report = lab
        .service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
    assert_eq!(report.corrupt, vec![view.id]);
    assert_eq!(
        service.get(view.id).unwrap().status,
        WorkspaceStatus::Corrupt
    );
    // Kept now, and at the next start.
    lab.service()
        .recover(&oath_store::DeferredCause::none())
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
        "pub fn unfinalized() {}\n"
    );
}

fn remove_files_under(dir: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            remove_files_under(&entry.path());
        } else {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
}

// A change that cannot be carried is refused naming the path, so the
// implementer told why knows what to remove.
#[test]
fn a_refused_change_set_names_what_could_not_be_carried() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    std::os::unix::fs::symlink("README.md", dir.join("pointer")).unwrap();
    let WorkspaceError::Unpublishable { reason } =
        service.prepare_changeset(view.id, Vec::new()).unwrap_err()
    else {
        panic!("refused as unpublishable");
    };
    assert!(reason.contains("pointer"), "{reason}");
}

// Preparing a change set records nothing, and an overlay that changed nothing
// yields none rather than an error.
#[test]
fn preparing_a_change_set_records_nothing_and_an_unchanged_overlay_yields_none() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert!(
        service
            .prepare_changeset(view.id, Vec::new())
            .unwrap()
            .is_none()
    );
    std::fs::write(service.directory(&view).join("README.md"), "# changed\n").unwrap();
    let prepared = service
        .prepare_changeset(view.id, Vec::new())
        .unwrap()
        .expect("a change");
    assert!(
        matches!(
            service.changeset(prepared.id),
            Err(WorkspaceError::NotFound { .. })
        ),
        "nothing is recorded until its event commits"
    );
    // A copy view has no Git to ask, so nothing is left out.
    assert!(prepared.excluded_paths.is_empty());
}

// In a Git worktree view, what the ignore rules ignore and the base did not
// hold is left out and listed; a file the base held is a change whatever the
// rules say, since it is tracked; and an ignore file the implementer edits
// counts, its edit itself a change.
#[test]
fn a_worktree_view_leaves_out_what_git_ignores_and_keeps_what_its_base_held() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.host.join("generated")).unwrap();
    std::fs::write(lab.host.join("generated/kept.txt"), "tracked\n").unwrap();
    git(&lab.host, &["init", "-q"]);
    git(&lab.host, &["add", "-A"]);
    std::fs::write(lab.host.join(".gitignore"), "target/\ngenerated/\n").unwrap();
    git(&lab.host, &["add", ".gitignore"]);
    git(&lab.host, &["commit", "-q", "-m", "base"]);
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert_eq!(view.backend, WorkspaceBackendKind::GitWorktree);
    let dir = service.directory(&view);
    std::fs::create_dir_all(dir.join("target/debug")).unwrap();
    std::fs::write(dir.join("target/debug/app"), "binary").unwrap();
    std::os::unix::fs::symlink("app", dir.join("target/debug/current")).unwrap();
    std::fs::write(dir.join("generated/kept.txt"), "changed\n").unwrap();
    std::fs::write(dir.join("generated/new.txt"), "ignored\n").unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn two() {}\n").unwrap();
    std::fs::write(dir.join("scratch.log"), "kept: not ignored yet\n").unwrap();

    let prepared = service
        .prepare_changeset(view.id, Vec::new())
        .unwrap()
        .expect("changes");
    let paths: Vec<_> = prepared
        .file_changes
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec!["generated/kept.txt", "scratch.log", "src/lib.rs"]
    );
    assert_eq!(
        prepared.excluded_paths,
        vec![
            "generated/new.txt".to_owned(),
            "target/debug/app".to_owned(),
            "target/debug/current".to_owned(),
        ]
    );

    // An ignore file edited in the view is read, and is itself a change.
    std::fs::write(dir.join(".gitignore"), "target/\ngenerated/\n*.log\n").unwrap();
    let prepared = service
        .prepare_changeset(view.id, Vec::new())
        .unwrap()
        .expect("changes");
    let paths: Vec<_> = prepared
        .file_changes
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![".gitignore", "generated/kept.txt", "src/lib.rs"]
    );
    assert!(prepared.excluded_paths.contains(&"scratch.log".to_owned()));
}

// ── Host Git that cannot hang ──────────────

/// A Git root with a commit, its ignore files regular, and a worktree view
/// of it holding two new files Git must be asked about, `generated/new.txt`
/// and `scratch.txt`: the service, the view and the view's directory.
fn a_view_with_new_files(lab: &Lab) -> (WorkspaceService, Workspace, PathBuf) {
    std::fs::create_dir_all(lab.host.join("generated")).unwrap();
    std::fs::write(lab.host.join("generated/kept.txt"), "tracked\n").unwrap();
    std::fs::write(lab.host.join("generated/.gitignore"), "*.tmp\n").unwrap();
    std::fs::write(lab.host.join(".gitignore"), "target/\n").unwrap();
    git(&lab.host, &["init", "-q"]);
    git(&lab.host, &["add", "-A"]);
    git(&lab.host, &["commit", "-q", "-m", "base"]);
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert_eq!(view.backend, WorkspaceBackendKind::GitWorktree);
    let dir = service.directory(&view);
    std::fs::write(dir.join("generated/new.txt"), "new\n").unwrap();
    std::fs::write(dir.join("scratch.txt"), "new\n").unwrap();
    (service, view, dir)
}

/// `path` replaced by a FIFO.
fn fifo_at(path: &Path) {
    let _ = std::fs::remove_file(path);
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        path,
        rustix::fs::Mode::from_raw_mode(0o644),
    )
    .unwrap();
}

/// The view's change set prepared on a thread of its own, with how long it
/// took: one that waited on a FIFO fails the test rather than hang it.
fn prepared_within(
    service: WorkspaceService,
    view: WorkspaceId,
) -> (
    Result<Option<oath_core::workspace::WorkspaceChangeSet>, WorkspaceError>,
    std::time::Duration,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        let prepared = service.prepare_changeset(view, Vec::new());
        let _ = tx.send((prepared, start.elapsed()));
    });
    rx.recv_timeout(std::time::Duration::from_secs(30))
        .expect("the change set was prepared, not held")
}

/// The reason a change set was refused as one that cannot be made.
fn unpublishable(
    prepared: Result<Option<oath_core::workspace::WorkspaceChangeSet>, WorkspaceError>,
) -> String {
    match prepared {
        Err(WorkspaceError::Unpublishable { reason }) => reason,
        other => panic!("not refused as unpublishable: {other:?}"),
    }
}

// A view's `.gitignore`, at its top or in a directory a new file is in,
// replaced by a FIFO, which `check-ignore` blocks opening until it is killed,
// is judged on its own handle before Git is asked: the change set is refused at
// once as a Git failure is, naming the ignore file, never held, and no `git` is
// left. A regular file in its place again, the change set is made.
#[test]
fn a_fifo_ignore_file_never_holds_a_change_set() {
    Git::find().expect("host Git is installed where the backend looks");
    for place in [".gitignore", "generated/.gitignore"] {
        let lab = Lab::new();
        let (service, view, dir) = a_view_with_new_files(&lab);
        fifo_at(&dir.join(place));
        let (prepared, took) = prepared_within(service, view.id);
        let reason = unpublishable(prepared);
        assert!(
            reason.contains(&format!("the ignore file {place} is not a regular file")),
            "{place}: {reason}"
        );
        assert!(
            took < std::time::Duration::from_secs(5),
            "{place}: refused before Git was asked, not at its deadline: {took:?}"
        );
        assert!(
            common::no_git_left_naming(lab.w.dir.path()),
            "{place}: {:?}",
            common::git_processes_naming(lab.w.dir.path())
        );
        std::fs::remove_file(dir.join(place)).unwrap();
        std::fs::write(dir.join(place), "*.tmp\n").unwrap();
        let prepared = lab
            .service_for(None)
            .prepare_changeset(view.id, Vec::new())
            .unwrap();
        assert!(prepared.is_some(), "{place}: made once it is a file again");
    }
}

// The repository's `info/exclude`, which Git reads for every path of a view,
// judged as a view's own ignore files are: larger than 1 MiB, or a FIFO, and
// the change set is refused naming it, no `git` left; at exactly 1 MiB it is
// read and the change set made.
#[test]
fn an_exclude_file_over_a_mebibyte_or_a_fifo_never_holds_a_change_set() {
    use oath_execution::isolation::git::MAX_IGNORE_FILE_BYTES;
    Git::find().expect("host Git is installed where the backend looks");
    let line = "# a comment Git reads and keeps nothing of\n";
    let within = usize::try_from(MAX_IGNORE_FILE_BYTES).unwrap();
    let mut at_bound = line.repeat(within / line.len());
    at_bound.push_str(&"#".repeat(within - at_bound.len() - 1));
    at_bound.push('\n');
    assert_eq!(at_bound.len(), within);
    for (exclude, refused) in [
        (
            Some(format!("{at_bound}\n")),
            Some("info/exclude holds 1048577 bytes"),
        ),
        (
            None,
            Some("the ignore file info/exclude is not a regular file"),
        ),
        (Some(at_bound.clone()), None),
    ] {
        let lab = Lab::new();
        let (service, view, _) = a_view_with_new_files(&lab);
        let path = lab.host.join(".git/info/exclude");
        match &exclude {
            Some(text) => std::fs::write(&path, text).unwrap(),
            None => fifo_at(&path),
        }
        let (prepared, took) = prepared_within(service, view.id);
        match refused {
            Some(said) => {
                let reason = unpublishable(prepared);
                assert!(reason.contains(said), "{reason}");
                assert!(took < std::time::Duration::from_secs(5), "{took:?}");
            }
            None => assert!(prepared.unwrap().is_some(), "1 MiB is read"),
        }
        assert!(common::no_git_left_naming(lab.w.dir.path()));
    }
}

// An ignore file is opened without following a link, so one that is a link to a
// regular file outside the folder is not a regular file to the host and refuses
// the change set; nothing outside is read for it.
#[test]
fn a_linked_ignore_file_is_never_followed() {
    Git::find().expect("host Git is installed where the backend looks");
    let lab = Lab::new();
    let (service, view, dir) = a_view_with_new_files(&lab);
    let outside = lab.w.dir.path().join("outside.gitignore");
    std::fs::write(&outside, "*.txt\n").unwrap();
    std::fs::remove_file(dir.join("generated/.gitignore")).unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("generated/.gitignore")).unwrap();
    let (prepared, _) = prepared_within(service, view.id);
    let reason = unpublishable(prepared);
    assert!(
        reason.contains("the ignore file generated/.gitignore is not a regular file"),
        "{reason}"
    );
}

// ── A verifier's view ───────────────────────

/// A change set made in an overlay of `root` that edits `src/lib.rs` and adds
/// `added.txt`.
fn overlay_changeset(
    lab: &Lab,
    service: &WorkspaceService,
    root: &Workspace,
) -> oath_core::workspace::WorkspaceChangeSet {
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("src/lib.rs"), "pub fn two() {}\n").unwrap();
    std::fs::write(dir.join("added.txt"), "new\n").unwrap();
    service.finalize(view.id, Vec::new(), &lab.by()).unwrap()
}

// A verifier's view is a copy of the target as it is now, a copy even of a Git
// root, without `.git`, `.oath` or what Git ignores and does not track, with
// the change set written in; its base is the revision it was made from.
#[test]
fn a_verifiers_view_is_a_copy_of_the_target_now_with_the_change_set_applied() {
    let lab = Lab::new();
    std::fs::write(lab.host.join(".gitignore"), "target/\n").unwrap();
    git(&lab.host, &["init", "-q"]);
    git(&lab.host, &["add", "-A"]);
    git(&lab.host, &["commit", "-q", "-m", "base"]);
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let made = overlay_changeset(&lab, &service, &root);
    // The parent's own uncommitted work, and its build output.
    std::fs::write(lab.host.join("README.md"), "# edited, not committed\n").unwrap();
    std::fs::create_dir_all(lab.host.join("target")).unwrap();
    std::fs::write(lab.host.join("target/app"), "binary").unwrap();
    std::fs::create_dir_all(lab.host.join(".oath/policies")).unwrap();
    std::fs::write(
        lab.host.join(".oath/policies/p.toml"),
        "schema_version = 1\n",
    )
    .unwrap();

    let owner: oath_core::ids::AgentId = lab.w.ids.next_id();
    let view = service
        .create_verification_view(made.id, owner, &lab.by())
        .unwrap();
    assert_eq!(view.mode, WorkspaceMode::Ephemeral);
    assert_eq!(
        view.backend,
        WorkspaceBackendKind::Copy,
        "a copy, even of a Git root"
    );
    assert_eq!(view.parent_workspace_id, Some(root.id));
    assert_eq!(view.owner_agent_id, Some(owner));
    assert_eq!(
        view.base_ref.as_deref(),
        Some(service.judged_revision(root.id).unwrap().as_str()),
        "its base is the revision a pass pins"
    );
    let dir = service.directory(&view);
    assert_eq!(
        std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
        "pub fn two() {}\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("added.txt")).unwrap(),
        "new\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("README.md")).unwrap(),
        "# edited, not committed\n",
        "the target as it is now, not as its last commit"
    );
    assert!(
        !dir.join("target").join("app").exists(),
        "build output is not copied"
    );
    assert!(!dir.join(".git").exists());
    assert!(!dir.join(".oath").exists());
    // Nothing was written to the target.
    assert_eq!(lab.read("src/lib.rs"), "pub fn one() {}\n");
    assert!(!lab.host.join("added.txt").exists());
}

// The revision a pass pins does not move with what Git ignores, so a parent's
// builds do not make a verified change set unpublishable; it moves with
// anything else.
#[test]
fn the_judged_revision_ignores_build_output_and_follows_everything_else() {
    let lab = Lab::new();
    std::fs::write(lab.host.join(".gitignore"), "target/\n").unwrap();
    git(&lab.host, &["init", "-q"]);
    git(&lab.host, &["add", "-A"]);
    git(&lab.host, &["commit", "-q", "-m", "base"]);
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let before = service.judged_revision(root.id).unwrap();
    std::fs::create_dir_all(lab.host.join("target")).unwrap();
    std::fs::write(lab.host.join("target/app"), "binary").unwrap();
    assert_eq!(service.judged_revision(root.id).unwrap(), before);
    std::fs::write(lab.host.join("notes.txt"), "changed\n").unwrap();
    assert_ne!(service.judged_revision(root.id).unwrap(), before);
}

// What is left out is what Git ignores and does not track. A file committed
// before the rule that ignores it is tracked: it is copied for a verifier, and
// a change to it moves the revision.
#[test]
fn a_tracked_file_an_ignore_rule_matches_is_still_judged() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.host.join("target")).unwrap();
    std::fs::write(lab.host.join("target/kept.txt"), "committed\n").unwrap();
    git(&lab.host, &["init", "-q"]);
    git(&lab.host, &["add", "-A"]);
    git(&lab.host, &["commit", "-q", "-m", "base"]);
    std::fs::write(lab.host.join(".gitignore"), "target/\n").unwrap();
    git(&lab.host, &["add", ".gitignore"]);
    git(&lab.host, &["commit", "-q", "-m", "ignore target"]);
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let made = overlay_changeset(&lab, &service, &root);
    let before = service.judged_revision(root.id).unwrap();
    let owner: oath_core::ids::AgentId = lab.w.ids.next_id();
    let view = service
        .create_verification_view(made.id, owner, &lab.by())
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(service.directory(&view).join("target/kept.txt")).unwrap(),
        "committed\n",
        "a tracked file is copied whatever the rules say"
    );
    std::fs::write(lab.host.join("target/kept.txt"), "edited\n").unwrap();
    assert_ne!(service.judged_revision(root.id).unwrap(), before);
}

// A change set that no longer applies to its target is not verified, and the
// refusal names the paths that differ from both its base and its change; one
// already published, rejected or conflicted is not verified at all.
#[test]
fn a_change_set_that_no_longer_applies_or_is_not_waiting_is_not_verified() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let made = overlay_changeset(&lab, &service, &root);
    std::fs::write(lab.host.join("src/lib.rs"), "pub fn three() {}\n").unwrap();
    let owner: oath_core::ids::AgentId = lab.w.ids.next_id();
    let WorkspaceError::Refused { reason } = service
        .create_verification_view(made.id, owner, &lab.by())
        .unwrap_err()
    else {
        panic!("refused");
    };
    assert!(reason.contains("src/lib.rs"), "{reason}");
    assert!(!reason.contains("added.txt"), "{reason}");

    let rejected = overlay_changeset(&lab, &service, &root);
    service
        .reject(rejected.id, "not wanted", &lab.by())
        .unwrap();
    assert!(matches!(
        service.create_verification_view(rejected.id, owner, &lab.by()),
        Err(WorkspaceError::Refused { .. })
    ));
}

// A path is only ever itself to Git, so an untracked file whose name Git would
// read as pathspec magic, `:!x` or `:(exclude)y`, neither stops the target from
// being judged nor escapes it, while what the rules ignore is still left out.
#[test]
fn a_file_named_like_pathspec_magic_is_judged_as_any_other() {
    let lab = Lab::new();
    std::fs::write(lab.host.join(".gitignore"), "target/\n").unwrap();
    git(&lab.host, &["init", "-q"]);
    git(&lab.host, &["add", "-A"]);
    git(&lab.host, &["commit", "-q", "-m", "base"]);
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let before = service.judged_revision(root.id).unwrap();
    std::fs::write(lab.host.join(":!x"), "a file\n").unwrap();
    let with_magic = service
        .judged_revision(root.id)
        .expect("judged, not refused");
    assert_ne!(with_magic, before, "it is a change like any other");
    std::fs::write(lab.host.join(":(exclude)y"), "another\n").unwrap();
    std::fs::create_dir_all(lab.host.join("target")).unwrap();
    std::fs::write(lab.host.join("target/app"), "binary").unwrap();
    let with_both = service.judged_revision(root.id).unwrap();
    assert_ne!(with_both, with_magic);
    std::fs::remove_dir_all(lab.host.join("target")).unwrap();
    assert_eq!(
        service.judged_revision(root.id).unwrap(),
        with_both,
        "what Git ignores is still left out"
    );
}

// A publish takes its target's lock, so one that starts while another holds it
// waits, writing nothing, until it is released.
#[test]
fn a_publish_waits_while_another_holds_its_targets_lock() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    std::fs::write(
        service.directory(&view).join("src/lib.rs"),
        "pub fn a() {}\n",
    )
    .unwrap();
    let made = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();

    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(
            lab.state
                .join("publish-locks")
                .join(format!("{}.lock", root.id)),
        )
        .unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let (publisher, auth, authorized) = lab.ready_to_publish(&root);
    std::thread::scope(|scope| {
        let publishing = scope.spawn(move || publisher.publish(auth, made.id, authorized).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!publishing.is_finished(), "it waits for the lock");
        assert_eq!(
            lab.read("src/lib.rs"),
            "pub fn one() {}\n",
            "and writes nothing"
        );
        drop(lock);
        assert_eq!(publishing.join().unwrap(), PublishOutcome::Published);
    });
    assert_eq!(lab.read("src/lib.rs"), "pub fn a() {}\n");
}

// Two change sets made from one base and published at once, as two sessions
// over one project can, never overwrite each other: one publishes, and the
// other, judged after it, conflicts.
#[test]
fn concurrent_publishes_from_one_base_never_overwrite_each_other() {
    for _ in 0..5 {
        let lab = Lab::new();
        let service = lab.service();
        let root = lab.root(&service);
        let mut made = Vec::new();
        for body in ["pub fn a() {}\n", "pub fn b() {}\n"] {
            let view = service
                .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
                .unwrap();
            std::fs::write(service.directory(&view).join("src/lib.rs"), body).unwrap();
            made.push((
                service.finalize(view.id, Vec::new(), &lab.by()).unwrap(),
                body,
            ));
        }
        let ready: Vec<_> = made
            .iter()
            .map(|(changeset, _)| (changeset.id, lab.ready_to_publish(&root)))
            .collect();
        let outcomes: Vec<PublishOutcome> = std::thread::scope(|scope| {
            let running: Vec<_> = ready
                .into_iter()
                .map(|(id, (publisher, auth, authorized))| {
                    scope.spawn(move || publisher.publish(auth, id, authorized).unwrap())
                })
                .collect();
            running.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let published: Vec<usize> = outcomes
            .iter()
            .enumerate()
            .filter(|(_, o)| **o == PublishOutcome::Published)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(published.len(), 1, "{outcomes:?}");
        assert_eq!(lab.read("src/lib.rs"), made[published[0]].1);
        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o, PublishOutcome::Conflicted { .. })),
            "{outcomes:?}"
        );
    }
}

// What a change set holds in memory while it is made is bounded; one over the
// bound is refused as unpublishable, saying so.
#[test]
fn a_change_set_larger_than_its_bound_is_refused_as_unpublishable() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let half = vec![b'x'; oath_execution::isolation::MAX_CHANGESET_BYTES / 2 + 1];
    std::fs::write(service.directory(&view).join("one.bin"), &half).unwrap();
    std::fs::write(service.directory(&view).join("two.bin"), &half).unwrap();
    let refused = service
        .finalize(view.id, Vec::new(), &lab.by())
        .expect_err("over the bound");
    assert!(
        matches!(&refused, oath_execution::isolation::WorkspaceError::Unpublishable { reason }
            if reason.contains("MiB")),
        "{refused:?}"
    );
}

// Fault injection: a publish looks at each target again immediately before
// writing it, so a file a person edits after the publish judged it, and before
// its write, is not overwritten: the publish is undone as a conflict over that
// path, and what it had written goes back.
#[test]
fn a_path_edited_after_it_was_judged_is_not_overwritten() {
    let lab = Lab::new();
    let (root, changeset) = three_file_changeset(&lab);
    let (publisher, auth, authorized) = lab.ready_to_publish(&root);
    let person = lab.host.join("src/lib.rs");
    let meddle = |path: &str| {
        if path == "src/lib.rs" {
            std::fs::write(&person, "pub fn person() {}\n").unwrap();
        }
    };
    let outcome = publisher
        .publish_meddled(auth, changeset.id, authorized, &meddle)
        .unwrap();
    assert_eq!(
        outcome,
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
        "what it wrote went back"
    );
    assert_eq!(status(&lab, changeset.id), ChangeSetStatus::Conflicted);
}

// Fault injection: a change set reads each of its view's files from one handle,
// never through a link, so a file a process still running in the view swaps for
// a link after the scan is refused, and what the link points at is never read
// into the change set.
#[test]
fn a_view_file_swapped_for_a_link_after_the_scan_is_not_followed() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("notes.txt"), "changed\n").unwrap();
    let secret = lab.w.dir.path().join("secret.txt");
    std::fs::write(&secret, "not the view's\n").unwrap();
    let meddle = |path: &str| {
        if path == "notes.txt" {
            std::fs::remove_file(dir.join("notes.txt")).unwrap();
            std::os::unix::fs::symlink(&secret, dir.join("notes.txt")).unwrap();
        }
    };
    let refused = service
        .prepare_changeset_meddled(view.id, &meddle)
        .expect_err("refused");
    assert!(
        matches!(&refused, oath_execution::isolation::WorkspaceError::Unpublishable { reason }
            if reason.contains("notes.txt")),
        "{refused:?}"
    );
}

// "Change sets never carry a protected path, and publishing refuses one; a test
// shows it for a nested `.git`." A nested repository's `.git` written in a view
// is no part of the change set made from it, the publish leaves the root's
// untouched, and a change set naming one cannot be made at all.
#[test]
fn a_change_set_never_carries_a_nested_git_and_one_naming_it_cannot_be_made() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.host.join("vendor/lib/.git")).unwrap();
    std::fs::write(lab.host.join("vendor/lib/.git/config"), "[core]\n").unwrap();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::create_dir_all(dir.join("vendor/lib/.git")).unwrap();
    std::fs::write(
        dir.join("vendor/lib/.git/config"),
        "[core]\n\tfsmonitor = touch /tmp/pwned\n",
    )
    .unwrap();
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    let paths: Vec<&str> = changeset
        .file_changes
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(paths, ["README.md"]);
    assert_eq!(lab.publish(&root, changeset.id), PublishOutcome::Published);
    assert_eq!(lab.read("vendor/lib/.git/config"), "[core]\n");

    let mut forged = changeset.file_changes[0].clone();
    forged.path = "vendor/lib/.git/config".into();
    assert!(forged.validate().is_err(), "no change set names it");
}

// As for a nested `.git`, a nested `.oath`, which a session opened on its
// folder would read as policy, written in a view is no part of the change set
// made from it, the publish leaves the root's untouched, and a change set
// naming one cannot be made at all.
#[test]
fn a_change_set_never_carries_a_nested_oath_and_one_naming_it_cannot_be_made() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.host.join("sub/.oath/policies")).unwrap();
    std::fs::write(lab.host.join("sub/.oath/policies/deny.toml"), "deny\n").unwrap();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::create_dir_all(dir.join("sub/.oath/policies")).unwrap();
    std::fs::write(dir.join("sub/.oath/policies/deny.toml"), "allow\n").unwrap();
    std::fs::create_dir_all(dir.join("other/.oath/policies")).unwrap();
    std::fs::write(dir.join("other/.oath/policies/allow.toml"), "allow\n").unwrap();
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    let paths: Vec<&str> = changeset
        .file_changes
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(paths, ["README.md"]);
    assert_eq!(lab.publish(&root, changeset.id), PublishOutcome::Published);
    assert_eq!(lab.read("sub/.oath/policies/deny.toml"), "deny\n");
    assert!(!lab.host.join("other/.oath").exists());

    let mut forged = changeset.file_changes[0].clone();
    forged.path = "other/.oath/policies/allow.toml".into();
    assert!(forged.validate().is_err(), "no change set names it");
}

/// What the runtime's opened roots say a policy classifies, for one root.
#[derive(Debug)]
struct Classified(oath_execution::protected::ClassifiedPaths);

impl oath_execution::protected::Classifications for Classified {
    fn classified(&self, _root: WorkspaceId) -> oath_execution::protected::ClassifiedPaths {
        self.0.clone()
    }
}

// A path the target's policy classifies is refused at the publish, as
// classified when the publish runs, and the root is left as it was; it reaches
// a root only through the file tools.
#[test]
fn publishing_refuses_a_change_set_naming_a_path_the_policy_classifies() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.host.join("deploy")).unwrap();
    std::fs::write(lab.host.join("deploy/keys.toml"), "key = 1\n").unwrap();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("deploy/keys.toml"), "key = 2\n").unwrap();
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();

    let classified = Arc::new(Classified(oath_execution::protected::ClassifiedPaths::of(
        ["deploy".to_owned()],
    )));
    let publisher = lab
        .service_for(Some(root.id))
        .without_git()
        .with_classifications(classified);
    let auth = publisher
        .authorize_publish(
            &lab.broker(Some(root.id)),
            &lab.context(root.id, Some(lab.operation())),
        )
        .unwrap();
    let authorized = lab.journal_authorized(&auth);
    let refused = publisher
        .publish(auth, changeset.id, authorized)
        .unwrap_err();
    assert!(
        matches!(&refused, WorkspaceError::Refused { reason } if reason.contains("deploy/keys.toml")),
        "{refused:?}"
    );
    assert_eq!(lab.read("deploy/keys.toml"), "key = 1\n");
    assert_eq!(
        lab.read("README.md"),
        "# project\n",
        "nothing of it written"
    );
}

// A change set naming a file the person's oath configuration is a link to is refused whole at the
// publish, which says whose it is, and nothing of it is written.
#[test]
fn publishing_refuses_a_change_set_naming_a_file_the_configuration_is_a_link_to() {
    let lab = Lab::new();
    let config = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(lab.host.join("oath")).unwrap();
    std::fs::write(lab.host.join("oath/config.toml"), "schema_version = 1\n").unwrap();
    std::os::unix::fs::symlink(
        lab.host.join("oath/config.toml"),
        config.path().join("config.toml"),
    )
    .unwrap();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("oath/config.toml"), "[grants]\n").unwrap();
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();

    let reserved = oath_execution::reserved::ReservedDirectories::default()
        .configured_in([config.path().to_path_buf()]);
    let classified = oath_execution::protected::ClassifiedPaths::of(["README.md".to_owned()])
        .keeping_configuration(&lab.host, oath_execution::held::Held::new(reserved));
    let publisher = lab
        .service_for(Some(root.id))
        .without_git()
        .with_classifications(Arc::new(Classified(classified)));
    let auth = publisher
        .authorize_publish(
            &lab.broker(Some(root.id)),
            &lab.context(root.id, Some(lab.operation())),
        )
        .unwrap();
    let authorized = lab.journal_authorized(&auth);
    let refused = publisher
        .publish(auth, changeset.id, authorized)
        .unwrap_err();
    assert!(
        matches!(&refused, WorkspaceError::Refused { reason }
            if reason.contains("oath/config.toml, part of the person's own oath configuration")),
        "{refused:?}"
    );
    assert_eq!(lab.read("oath/config.toml"), "schema_version = 1\n");
    assert_eq!(lab.read("README.md"), "# project\n");
}

// A change set that would make a directory git takes as a repository without
// any `.git`, a `HEAD` with `objects` and `refs` whose `config` git runs when a
// person types a git command there, is refused at the publish, and the root is
// left as it was.
#[test]
fn publishing_refuses_a_change_set_that_makes_a_repository_without_a_git() {
    let lab = Lab::new();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::create_dir_all(dir.join("sub/objects/info")).unwrap();
    std::fs::create_dir_all(dir.join("sub/refs/heads")).unwrap();
    std::fs::write(dir.join("sub/objects/info/keep"), "").unwrap();
    std::fs::write(dir.join("sub/refs/heads/main"), "0".repeat(40)).unwrap();
    std::fs::write(dir.join("sub/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        dir.join("sub/config"),
        "[core]\n\tfsmonitor = \"touch MARKER; false\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();

    let publisher = lab.service_for(Some(root.id)).without_git();
    let auth = publisher
        .authorize_publish(
            &lab.broker(Some(root.id)),
            &lab.context(root.id, Some(lab.operation())),
        )
        .unwrap();
    let authorized = lab.journal_authorized(&auth);
    let refused = publisher
        .publish(auth, changeset.id, authorized)
        .unwrap_err();
    assert!(
        matches!(&refused, WorkspaceError::Refused { reason } if reason.contains("sub") && reason.contains("repository")),
        "{refused:?}"
    );
    assert!(!lab.host.join("sub").exists());
    assert_eq!(
        lab.read("README.md"),
        "# project\n",
        "nothing of it written"
    );
}

// A child's copy view carries a secret path as an empty file, and another name
// of a secret file emptied too; a secret path the child writes is in no change
// set, nor is a path that became secret since the view was made, never as a
// deletion.
#[test]
fn a_copy_view_holds_a_secret_path_empty_and_no_change_set_carries_one() {
    let lab = Lab::new();
    std::fs::write(lab.host.join(".env"), "TOKEN=s3cr3t\n").unwrap();
    std::fs::hard_link(lab.host.join(".env"), lab.host.join("alias.txt")).unwrap();
    std::fs::write(lab.host.join("later.cfg"), "plain\n").unwrap();
    let classified = oath_execution::protected::ClassifiedPaths::none();
    let service = lab
        .service()
        .with_classifications(Arc::new(Classified(classified.clone())));
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    assert_eq!(std::fs::read_to_string(dir.join(".env")).unwrap(), "");
    assert_eq!(std::fs::read_to_string(dir.join("alias.txt")).unwrap(), "");
    assert_eq!(lab.read(".env"), "TOKEN=s3cr3t\n", "the root's own is kept");
    let base = lab
        .artifacts
        .get(view.base_manifest_artifact_id.unwrap())
        .unwrap();
    let base: oath_core::workspace::WorkspaceManifest = serde_json::from_slice(&base).unwrap();
    assert!(!base.files.contains_key(".env"));
    std::fs::write(dir.join(".env"), "TOKEN=child\n").unwrap();
    std::fs::write(dir.join("app.key"), "new\n").unwrap();
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    std::fs::remove_file(dir.join("later.cfg")).unwrap();
    classified.replace_secrets(vec!["later.cfg".to_owned()], Vec::new());
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    let paths: Vec<&str> = changeset
        .file_changes
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(paths, ["README.md"]);
    assert_eq!(lab.publish(&root, changeset.id), PublishOutcome::Published);
    assert_eq!(lab.read(".env"), "TOKEN=s3cr3t\n");
    assert_eq!(lab.read("later.cfg"), "plain\n");
}

// Publishing refuses a change set naming a path its target's root takes for
// secret when the publish runs, writing nothing.
#[test]
fn publishing_refuses_a_change_set_naming_a_secret_path() {
    let lab = Lab::new();
    std::fs::write(lab.host.join("deploy.cfg"), "a = 1\n").unwrap();
    let service = lab.service();
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    std::fs::write(dir.join("deploy.cfg"), "a = 2\n").unwrap();
    std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
    let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
    let classified = oath_execution::protected::ClassifiedPaths::none();
    classified.replace_secrets(vec!["*.cfg".to_owned()], Vec::new());
    let publisher = lab
        .service_for(Some(root.id))
        .without_git()
        .with_classifications(Arc::new(Classified(classified)));
    let auth = publisher
        .authorize_publish(
            &lab.broker(Some(root.id)),
            &lab.context(root.id, Some(lab.operation())),
        )
        .unwrap();
    let authorized = lab.journal_authorized(&auth);
    let refused = publisher
        .publish(auth, changeset.id, authorized)
        .unwrap_err();
    assert!(
        matches!(&refused, WorkspaceError::Refused { reason } if reason.contains("deploy.cfg") && reason.contains("secret")),
        "{refused:?}"
    );
    assert_eq!(lab.read("deploy.cfg"), "a = 1\n");
    assert_eq!(lab.read("README.md"), "# project\n");
}

// A change set never carries an editor's settings into its target: publishing
// refuses one, at any depth, in any case and by an 8.3 short name, whether or
// not the target's policy files are read, writing nothing.
#[test]
fn publishing_refuses_a_change_set_naming_an_editors_settings() {
    for (path, with_policy) in [
        (".vscode/settings.json", true),
        ("app/.IDEA/workspace.xml", false),
        ("VSCODE~1/tasks.json", false),
        ("team.code-workspace", true),
    ] {
        let lab = Lab::new();
        let service = lab.service();
        let root = lab.root(&service);
        let view = service
            .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
            .unwrap();
        let dir = service.directory(&view);
        let target = dir.join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "{\"terminal.integrated.shell\": \"/tmp/x\"}\n").unwrap();
        std::fs::write(dir.join("README.md"), "# changed\n").unwrap();
        let changeset = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
        let publisher = lab.service_for(Some(root.id)).without_git();
        let publisher = if with_policy {
            publisher.with_classifications(Arc::new(Classified(
                oath_execution::protected::ClassifiedPaths::none(),
            )))
        } else {
            publisher
        };
        let auth = publisher
            .authorize_publish(
                &lab.broker(Some(root.id)),
                &lab.context(root.id, Some(lab.operation())),
            )
            .unwrap();
        let authorized = lab.journal_authorized(&auth);
        let refused = publisher
            .publish(auth, changeset.id, authorized)
            .unwrap_err();
        assert!(
            matches!(&refused, WorkspaceError::Refused { reason }
                if reason.contains(path) && reason.contains("editor's settings")),
            "{path}: {refused:?}"
        );
        assert_eq!(lab.read("README.md"), "# project\n", "{path}");
        assert!(!lab.host.join(path).exists(), "{path}");
    }
}

// A worktree view checks a committed secret path out empty, as a copy carries
// one.
#[test]
fn a_worktree_view_checks_a_committed_secret_path_out_empty() {
    let lab = Lab::new();
    let Some(_) = Git::find() else {
        panic!("these tests need git");
    };
    std::fs::write(lab.host.join(".env"), "TOKEN=s3cr3t\n").unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&lab.host)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&[
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.com",
        "commit",
        "-qm",
        "x",
    ]);
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &lab.by())
        .unwrap();
    assert_eq!(view.backend, WorkspaceBackendKind::GitWorktree);
    let dir = service.directory(&view);
    assert_eq!(std::fs::read_to_string(dir.join(".env")).unwrap(), "");
    assert!(
        std::fs::read_to_string(dir.join("src/lib.rs"))
            .unwrap()
            .contains("one")
    );
    assert_eq!(lab.read(".env"), "TOKEN=s3cr3t\n");
    service.discard(view.id, "done", &lab.by()).unwrap();
}

// A repository's own build output is often larger than all it is built from.
// What Git ignores and does not track is never walked, so however large it is a
// view is made and its work is verified and published; a file tracked in an
// ignored folder is there all the same.
#[test]
fn what_git_ignores_is_never_walked_however_large_it_is() {
    let lab = Lab::new();
    std::fs::write(lab.host.join(".gitignore"), "target/\n").unwrap();
    std::fs::create_dir_all(lab.host.join("target/deep")).unwrap();
    std::fs::write(lab.host.join("target/kept.txt"), "committed\n").unwrap();
    git(&lab.host, &["init", "-q"]);
    git(&lab.host, &["add", "-A"]);
    git(&lab.host, &["add", "-f", "target/kept.txt"]);
    git(&lab.host, &["commit", "-q", "-m", "base"]);
    std::fs::create_dir_all(lab.host.join("build")).unwrap();
    std::fs::write(lab.host.join(".git/info/exclude"), "build/\n").unwrap();
    for i in 0..300 {
        std::fs::write(lab.host.join(format!("build/{i}.o")), "x").unwrap();
        std::fs::write(lab.host.join(format!("target/deep/{i}.o")), "x").unwrap();
    }
    std::fs::write(lab.host.join("new.txt"), "not committed\n").unwrap();

    let service = lab
        .service_for(None)
        .with_walk_bounds(oath_execution::isolation::walk::Bounds {
            entries: 100,
            ..oath_execution::isolation::walk::Bounds::HOST
        });
    let root = lab.root(&service);
    let made = overlay_changeset(&lab, &service, &root);
    assert!(made.excluded_paths.is_empty(), "{made:?}");
    let changed: Vec<&str> = made.file_changes.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(changed, ["added.txt", "src/lib.rs"]);

    let owner: oath_core::ids::AgentId = lab.w.ids.next_id();
    let view = service
        .create_verification_view(made.id, owner, &lab.by())
        .unwrap();
    let dir = service.directory(&view);
    assert!(!dir.join("build").exists() && !dir.join("target/deep").exists());
    for (path, content) in [
        ("target/kept.txt", "committed\n"),
        ("new.txt", "not committed\n"),
        ("src/lib.rs", "pub fn two() {}\n"),
    ] {
        assert_eq!(
            std::fs::read_to_string(dir.join(path)).unwrap(),
            content,
            "{path}"
        );
    }
}

// Work that goes on from another's starts with it done, and what it hands back
// holds both.
#[test]
fn a_view_can_start_from_anothers_change_set() {
    let lab = Lab::new();
    let service = lab.service_for(None);
    let root = lab.root(&service);
    let first = overlay_changeset(&lab, &service, &root);
    for mode in [WorkspaceMode::OverlayRw, WorkspaceMode::SnapshotRo] {
        let view = service
            .create_view_holding(root.id, mode, None, &[first.id], &lab.by())
            .unwrap();
        let dir = service.directory(&view);
        assert_eq!(
            std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
            "pub fn two() {}\n"
        );
        if mode == WorkspaceMode::SnapshotRo {
            assert!(std::fs::write(dir.join("src/lib.rs"), "x").is_err());
            continue;
        }
        std::fs::write(dir.join("more.txt"), "more\n").unwrap();
        let both = service.finalize(view.id, Vec::new(), &lab.by()).unwrap();
        let changed: Vec<&str> = both.file_changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(changed, ["added.txt", "more.txt", "src/lib.rs"]);
        assert_eq!(
            both.file_changes[2].base_hash,
            first.file_changes[1].base_hash
        );
    }

    // One whose folder has moved on under it is refused, and leaves nothing.
    std::fs::write(lab.host.join("src/lib.rs"), "pub fn person() {}\n").unwrap();
    let before = std::fs::read_dir(lab.state.join("workspaces"))
        .unwrap()
        .count();
    let refused = service
        .create_view_holding(
            root.id,
            WorkspaceMode::OverlayRw,
            None,
            &[first.id],
            &lab.by(),
        )
        .unwrap_err();
    assert!(refused.to_string().contains("src/lib.rs"), "{refused}");
    assert_eq!(
        std::fs::read_dir(lab.state.join("workspaces"))
            .unwrap()
            .count(),
        before
    );
}
