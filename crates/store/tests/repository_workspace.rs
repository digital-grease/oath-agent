//! The workspace, change-set and publish-journal stores, rules read from
//! policy files, who answered an approval, and a waiting turn resumed
//! (migration 0010).
//!
//! The refusals are the tests that matter. A second root for one directory, a
//! view ended twice, a change set published from a state it cannot leave, two
//! journals open for one change set, a rule withdrawn twice, a finished turn
//! reopened: each would let the record say something that did not happen.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    ResourceMatch,
};
use oath_core::event::{
    ChangeSetConflicted, ChangeSetCreated, ChangeSetPublishStarted, ChangeSetPublished,
    ChangeSetRejected, DomainEvent, NewEvent, PolicyRuleCreated, PolicyRuleRevoked, StreamRef,
    TurnCompleted, TurnResumed, TurnStarted, TurnWaiting, WorkspaceCreated, WorkspaceEnded,
};
use oath_core::ids::{ArtifactId, ChangeSetId, OperationId, PublishJournalId, WorkspaceId};
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::session::{LoopOutcome, Turn, TurnStatus};
use oath_core::workspace::{
    ChangeSetStatus, FileChange, FileChangeKind, PublishBackup, PublishJournal,
    PublishJournalStatus, Workspace, WorkspaceBackendKind, WorkspaceChangeSet, WorkspaceMode,
    WorkspaceStatus,
};
use oath_store::artifact::{ArtifactCatalog, ArtifactStore, PutRequest, SqliteArtifactCatalog};
use oath_store::repository::{changeset, policy, session, workspace};
use oath_store::{StateMutation, StoreError};

fn blob(h: &Harness, bytes: &[u8]) -> ArtifactId {
    h.artifacts
        .put(
            bytes,
            PutRequest::new(ArtifactKind::Blob, "application/octet-stream"),
        )
        .unwrap()
        .id
}

fn hash(byte: u8) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
}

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

fn root(h: &Harness, path: &str) -> Workspace {
    Workspace {
        id: h.world.next_id(),
        backend: WorkspaceBackendKind::HostDirectory,
        host_path: Some(path.to_owned()),
        base_ref: None,
        base_manifest_artifact_id: None,
        parent_workspace_id: None,
        mode: WorkspaceMode::LiveRw,
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: h.now(),
        ended_at: None,
    }
}

fn view(h: &Harness, parent: &Workspace) -> Workspace {
    Workspace {
        id: h.world.next_id(),
        backend: WorkspaceBackendKind::Copy,
        host_path: None,
        base_ref: Some(hash(9).to_string()),
        base_manifest_artifact_id: Some(blob(h, b"{\"files\":{}}")),
        parent_workspace_id: Some(parent.id),
        mode: WorkspaceMode::OverlayRw,
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: h.now(),
        ended_at: None,
    }
}

fn create(h: &Harness, workspace: &Workspace) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::workspace(workspace.id),
        DomainEvent::WorkspaceCreated(WorkspaceCreated::from(workspace)),
        vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
    )
}

fn end(h: &Harness, id: WorkspaceId, status: WorkspaceStatus) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::workspace(id),
        DomainEvent::WorkspaceEnded(WorkspaceEnded {
            workspace_id: id,
            status,
            reason: "test".into(),
        }),
        vec![StateMutation::EndWorkspace {
            workspace_id: id,
            status,
        }],
    )
}

#[test]
fn one_directory_has_one_root() {
    // A workspace-scoped rule binds every session on a directory only if the
    // directory has one root, so a second root for the same path is refused, by
    // the index, even to a writer that did not look first.
    let h = Harness::new();
    let first = root(&h, "/home/user/project");
    create(&h, &first).unwrap();
    let found = workspace::find_root(&h.db.reader().unwrap(), "/home/user/project").unwrap();
    assert_eq!(found, Some(first));

    let second = root(&h, "/home/user/project");
    assert!(matches!(
        create(&h, &second).unwrap_err(),
        StoreError::AlreadyExists { .. }
    ));
    create(&h, &root(&h, "/home/user/other")).unwrap();
}

#[test]
fn a_view_ends_once_and_a_root_never_ends() {
    let h = Harness::new();
    let parent = root(&h, "/repo");
    create(&h, &parent).unwrap();
    let child = view(&h, &parent);
    create(&h, &child).unwrap();
    assert_eq!(
        workspace::list_live_views(&h.db.reader().unwrap()).unwrap(),
        vec![child.clone()]
    );

    end(&h, child.id, WorkspaceStatus::Discarded).unwrap();
    let stored = workspace::get(&h.db.reader().unwrap(), child.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, WorkspaceStatus::Discarded);
    assert!(stored.ended_at.is_some());
    assert!(
        workspace::list_live_views(&h.db.reader().unwrap())
            .unwrap()
            .is_empty()
    );

    // A second end would overwrite the first one's status and time.
    assert!(matches!(
        end(&h, child.id, WorkspaceStatus::Lost).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
    // A root outlives every session on it.
    assert!(matches!(
        end(&h, parent.id, WorkspaceStatus::Discarded).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
    // `ACTIVE` ends nothing.
    let other = view(&h, &parent);
    create(&h, &other).unwrap();
    assert!(matches!(
        end(&h, other.id, WorkspaceStatus::Active).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
    // Nor does `PUBLISHED`, which a change set carries and a view never
    // enters in this build.
    assert!(matches!(
        end(&h, other.id, WorkspaceStatus::Published).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
}

#[test]
fn a_record_that_contradicts_its_kind_is_refused_before_it_is_stored() {
    let h = Harness::new();
    let mut located_view = view(&h, &root(&h, "/repo"));
    located_view.host_path = Some("/elsewhere".into());
    assert!(matches!(
        create(&h, &located_view).unwrap_err(),
        StoreError::Domain(_)
    ));
}

fn modified(h: &Harness, path: &str) -> FileChange {
    FileChange {
        path: path.to_owned(),
        kind: FileChangeKind::Modified,
        base_hash: Some(hash(1)),
        target_hash: Some(hash(2)),
        executable: Some(false),
        content_artifact_id: Some(blob(h, path.as_bytes())),
    }
}

fn changeset_in(h: &Harness, source: &Workspace, target: &Workspace) -> WorkspaceChangeSet {
    WorkspaceChangeSet {
        id: h.world.next_id(),
        source_workspace_id: source.id,
        target_workspace_id: target.id,
        base_ref: source.base_ref.clone().unwrap(),
        file_changes: vec![
            modified(h, "src/lib.rs"),
            FileChange {
                path: "src/new.rs".into(),
                kind: FileChangeKind::Added,
                base_hash: None,
                target_hash: Some(hash(3)),
                executable: Some(true),
                content_artifact_id: Some(blob(h, b"new")),
            },
            FileChange {
                path: "old.txt".into(),
                kind: FileChangeKind::Deleted,
                base_hash: Some(hash(4)),
                target_hash: None,
                executable: None,
                content_artifact_id: None,
            },
        ],
        diff_artifact_id: blob(h, b"--- a\n+++ b\n"),
        test_artifact_ids: vec![blob(h, b"test result: ok")],
        status: ChangeSetStatus::Created,
        reviewed_revision: None,
        excluded_paths: Vec::new(),
        created_at: h.now(),
    }
}

struct Scene {
    target: Workspace,
    source: Workspace,
    changeset: WorkspaceChangeSet,
    operation_id: OperationId,
}

fn scene(h: &Harness, b: &Bootstrap) -> Scene {
    let target = root(h, "/repo");
    create(h, &target).unwrap();
    let source = view(h, &target);
    create(h, &source).unwrap();
    let changeset = changeset_in(h, &source, &target);
    commit(
        h,
        StreamRef::workspace(source.id),
        DomainEvent::ChangeSetCreated(ChangeSetCreated::from(&changeset)),
        vec![StateMutation::InsertChangeSet(Box::new(changeset.clone()))],
    )
    .unwrap();
    let operation = Operation {
        id: h.world.next_id(),
        kind: "workspace.publish".into(),
        principal_id: b.principal_id,
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        status: OperationStatus::Authorized,
        idempotency_key: None,
        recovery_strategy: RecoveryStrategy::JournalReconcile,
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
        DomainEvent::ChangeSetRejected(ChangeSetRejected {
            changeset_id: ChangeSetId::generate(),
            reason: "a carrier event for the operation row; never read".into(),
        }),
        vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
    )
    .unwrap();
    Scene {
        target,
        source,
        changeset,
        operation_id: operation.id,
    }
}

fn journal(h: &Harness, s: &Scene) -> PublishJournal {
    PublishJournal {
        id: h.world.next_id(),
        changeset_id: s.changeset.id,
        target_workspace_id: s.target.id,
        operation_id: s.operation_id,
        backups: vec![
            PublishBackup {
                path: "old.txt".into(),
                backup_artifact_id: Some(blob(h, b"old")),
                mode: Some(0o600),
            },
            PublishBackup {
                path: "src/lib.rs".into(),
                backup_artifact_id: Some(blob(h, b"lib")),
                mode: Some(0o755),
            },
            PublishBackup {
                path: "src/new.rs".into(),
                backup_artifact_id: None,
                mode: None,
            },
        ],
        status: PublishJournalStatus::Open,
        started_at: h.now(),
        ended_at: None,
    }
}

fn start(h: &Harness, s: &Scene, journal: &PublishJournal) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::workspace(s.source.id),
        DomainEvent::ChangeSetPublishStarted(ChangeSetPublishStarted {
            changeset_id: s.changeset.id,
            journal_id: journal.id,
            operation_id: s.operation_id,
        }),
        vec![StateMutation::StartPublish(Box::new(journal.clone()))],
    )
}

fn status(h: &Harness, id: ChangeSetId) -> ChangeSetStatus {
    changeset::get(&h.db.reader().unwrap(), id)
        .unwrap()
        .unwrap()
        .status
}

#[test]
fn a_change_set_round_trips_with_every_file_and_artifact() {
    let h = Harness::new();
    let b = h.bootstrap();
    let s = scene(&h, &b);
    let mut expected = s.changeset.clone();
    expected.file_changes.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(
        changeset::get(&h.db.reader().unwrap(), s.changeset.id).unwrap(),
        Some(expected)
    );
}

#[test]
fn a_publish_completes_once_from_publishing() {
    // The journal is written before any file changes and closed once, with the
    // change set, in the same commit.
    let h = Harness::new();
    let b = h.bootstrap();
    let s = scene(&h, &b);
    let j = journal(&h, &s);
    start(&h, &s, &j).unwrap();
    assert_eq!(status(&h, s.changeset.id), ChangeSetStatus::Publishing);
    let open = changeset::list_open_journals(&h.db.reader().unwrap()).unwrap();
    assert_eq!(open, vec![j.clone()], "backups come back in path order");

    // Two journals open at once would each read the other's writes as a
    // conflict.
    assert!(start(&h, &s, &journal(&h, &s)).is_err());

    let published = || {
        commit(
            &h,
            StreamRef::workspace(s.source.id),
            DomainEvent::ChangeSetPublished(ChangeSetPublished {
                changeset_id: s.changeset.id,
                journal_id: j.id,
            }),
            vec![StateMutation::CompletePublish {
                changeset_id: s.changeset.id,
                journal_id: j.id,
            }],
        )
    };
    // A journal closes only with its own change set: another change set's
    // publish, naming this journal, changes nothing.
    let other = changeset_in(&h, &s.source, &s.target);
    commit(
        &h,
        StreamRef::workspace(s.source.id),
        DomainEvent::ChangeSetCreated(ChangeSetCreated::from(&other)),
        vec![StateMutation::InsertChangeSet(Box::new(other.clone()))],
    )
    .unwrap();
    let other_scene = Scene {
        target: s.target.clone(),
        source: s.source.clone(),
        changeset: other.clone(),
        operation_id: s.operation_id,
    };
    start(&h, &other_scene, &journal(&h, &other_scene)).unwrap();
    let crossed = commit(
        &h,
        StreamRef::workspace(s.source.id),
        DomainEvent::ChangeSetPublished(ChangeSetPublished {
            changeset_id: other.id,
            journal_id: j.id,
        }),
        vec![StateMutation::CompletePublish {
            changeset_id: other.id,
            journal_id: j.id,
        }],
    );
    assert!(crossed.is_err(), "another change set closed this journal");
    assert_eq!(
        status(&h, other.id),
        ChangeSetStatus::Publishing,
        "nothing moved"
    );

    published().unwrap();
    assert_eq!(status(&h, s.changeset.id), ChangeSetStatus::Published);
    let closed = changeset::get_journal(&h.db.reader().unwrap(), j.id)
        .unwrap()
        .unwrap();
    assert_eq!(closed.status, PublishJournalStatus::Completed);
    assert!(closed.ended_at.is_some());
    assert!(
        changeset::list_open_journals(&h.db.reader().unwrap())
            .unwrap()
            .iter()
            .all(|open| open.id != j.id),
        "only the other change set's journal is still open"
    );
    assert!(matches!(
        published().unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
}

#[test]
fn a_backup_keeps_its_mode_and_a_mode_needs_a_backup() {
    // A rollback restores a file's permissions with its content, so the mode is
    // stored with the backup, and a mode for a file that had nothing saved is
    // malformed.
    let h = Harness::new();
    let b = h.bootstrap();
    let s = scene(&h, &b);
    let j = journal(&h, &s);
    start(&h, &s, &j).unwrap();
    let stored = changeset::get_journal(&h.db.reader().unwrap(), j.id)
        .unwrap()
        .unwrap();
    let modes: Vec<_> = stored.backups.iter().map(|b| b.mode).collect();
    assert_eq!(modes, [Some(0o600), Some(0o755), None]);

    let h = Harness::new();
    let b = h.bootstrap();
    let s = scene(&h, &b);
    let mut bad = journal(&h, &s);
    bad.backups[2].mode = Some(0o644);
    assert!(start(&h, &s, &bad).is_err());
}

#[test]
fn a_conflict_mid_publish_rolls_its_journal_back_and_one_before_has_none() {
    let h = Harness::new();
    let b = h.bootstrap();
    let s = scene(&h, &b);
    let conflict = |journal_id: Option<PublishJournalId>| {
        commit(
            &h,
            StreamRef::workspace(s.source.id),
            DomainEvent::ChangeSetConflicted(ChangeSetConflicted::new(
                s.changeset.id,
                journal_id,
                &["src/lib.rs".to_owned()],
            )),
            vec![StateMutation::ConflictChangeSet {
                changeset_id: s.changeset.id,
                journal_id,
            }],
        )
    };
    // Naming a journal before a publish started would close one that is not
    // there.
    assert!(conflict(Some(h.world.next_id())).is_err());

    let j = journal(&h, &s);
    start(&h, &s, &j).unwrap();
    // A conflict found mid-publish must roll back the journal it found, or the
    // journal stays open and recovery would try to finish it.
    assert!(conflict(None).is_err());
    conflict(Some(j.id)).unwrap();
    assert_eq!(status(&h, s.changeset.id), ChangeSetStatus::Conflicted);
    let closed = changeset::get_journal(&h.db.reader().unwrap(), j.id)
        .unwrap()
        .unwrap();
    assert_eq!(closed.status, PublishJournalStatus::RolledBack);
}

#[test]
fn a_change_set_that_ended_cannot_be_published_or_rejected() {
    let h = Harness::new();
    let b = h.bootstrap();
    let s = scene(&h, &b);
    let reject = || {
        commit(
            &h,
            StreamRef::workspace(s.source.id),
            DomainEvent::ChangeSetRejected(ChangeSetRejected {
                changeset_id: s.changeset.id,
                reason: "superseded".into(),
            }),
            vec![StateMutation::RejectChangeSet {
                changeset_id: s.changeset.id,
            }],
        )
    };
    reject().unwrap();
    assert_eq!(status(&h, s.changeset.id), ChangeSetStatus::Rejected);
    assert!(matches!(
        reject().unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
    assert!(matches!(
        start(&h, &s, &journal(&h, &s)).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
}

#[test]
fn what_a_change_set_or_journal_stores_is_never_collected() {
    // A change set's content, diff and tests, a view's base manifest and a
    // journal's backups are referenced from rows rather than events.
    // Collecting any of them would leave a change set that cannot be published
    // or a publish that cannot be undone.
    let h = Harness::new();
    let b = h.bootstrap();
    let s = scene(&h, &b);
    let j = journal(&h, &s);
    start(&h, &s, &j).unwrap();
    let orphan = blob(&h, b"nobody names me");

    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));
    let collectable: Vec<ArtifactId> = catalog
        .collectable(1000)
        .unwrap()
        .iter()
        .map(|c| c.artifact_id)
        .collect();
    assert!(collectable.contains(&orphan), "the control is collectable");
    let held = s
        .changeset
        .file_changes
        .iter()
        .filter_map(|c| c.content_artifact_id)
        .chain([s.changeset.diff_artifact_id])
        .chain(s.changeset.test_artifact_ids.iter().copied())
        .chain(s.source.base_manifest_artifact_id)
        .chain(j.backups.iter().filter_map(|b| b.backup_artifact_id));
    for artifact in held {
        assert!(
            !collectable.contains(&artifact),
            "{artifact} was collectable"
        );
    }
}

fn file_rule(h: &Harness, file: &str) -> PolicyRule {
    PolicyRule {
        id: h.world.next_id(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Deny,
        matcher: PolicyMatcher::Capability {
            capability: "network.connect".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: Some(file.to_owned()),
        created_at: h.now(),
        revoked_at: None,
    }
}

#[test]
fn a_file_rule_keeps_its_provenance_and_is_withdrawn_once() {
    // A rule read from a file is stored with the file, and withdrawn rather
    // than deleted when the file stops holding it.
    let h = Harness::new();
    let rule = file_rule(&h, "/home/user/.config/oath/policies/net.toml");
    commit(
        &h,
        StreamRef::system(),
        DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
        vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
    )
    .unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(policy::get(&reader, rule.id).unwrap(), Some(rule.clone()));
    assert_eq!(
        policy::list_file_rules_in_force(&reader).unwrap(),
        vec![rule.clone()]
    );
    drop(reader);

    let revoke = || {
        commit(
            &h,
            StreamRef::system(),
            DomainEvent::PolicyRuleRevoked(PolicyRuleRevoked {
                rule_id: rule.id,
                reason: "no longer in its file".into(),
            }),
            vec![StateMutation::RevokePolicyRule { rule_id: rule.id }],
        )
    };
    revoke().unwrap();
    let reader = h.db.reader().unwrap();
    let withdrawn = policy::get(&reader, rule.id).unwrap().unwrap();
    assert!(withdrawn.revoked_at.is_some(), "kept, not deleted");
    assert!(!withdrawn.is_in_force(h.now()));
    assert!(
        policy::list_file_rules_in_force(&reader)
            .unwrap()
            .is_empty()
    );
    drop(reader);
    assert!(matches!(
        revoke().unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
}

#[test]
fn a_file_rule_is_the_same_rule_when_it_says_the_same_thing() {
    // An unchanged file loaded again must find its rules, not record them a
    // second time: identity, trust and times are not what a rule says.
    let h = Harness::new();
    let first = file_rule(&h, "/etc/oath/policies/base.toml");
    let mut again = file_rule(&h, "/etc/oath/policies/base.toml");
    again.trusted = false;
    assert_ne!(first.id, again.id);
    assert_eq!(
        policy::file_rule_digest(&first),
        policy::file_rule_digest(&again)
    );

    let mut changed = again.clone();
    changed.effect = PolicyEffect::RequireApproval;
    assert_ne!(
        policy::file_rule_digest(&first),
        policy::file_rule_digest(&changed)
    );
    let elsewhere = file_rule(&h, "/etc/oath/policies/other.toml");
    assert_ne!(
        policy::file_rule_digest(&first),
        policy::file_rule_digest(&elsewhere)
    );
}

#[test]
fn only_a_waiting_turn_resumes() {
    // `WAITING` is not terminal. A finished turn is.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn = Turn {
        agent_id: None,
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: Some(b.task_id),
        root_agent_id: b.agent_id,
        status: TurnStatus::Running,
        trigger_event_id: h.world.next_id(),
        intent: None,
        budget_id: None,
        started_at: h.now(),
        completed_at: None,
    };
    commit(
        &h,
        StreamRef::session(b.session_id),
        DomainEvent::TurnStarted(TurnStarted {
            turn_id: turn.id,
            trigger_event_id: turn.trigger_event_id,
            intent: None,
            budget_id: None,
        }),
        vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
    )
    .unwrap();
    let complete = |outcome: LoopOutcome| {
        commit(
            &h,
            StreamRef::session(b.session_id),
            DomainEvent::TurnCompleted(TurnCompleted {
                turn_id: turn.id,
                status: outcome.turn_status(),
                outcome,
                ending: None,
                usage: None,
            }),
            vec![StateMutation::CompleteTurn {
                turn_id: turn.id,
                status: outcome.turn_status(),
            }],
        )
    };
    let resume = || {
        commit(
            &h,
            StreamRef::session(b.session_id),
            DomainEvent::TurnResumed(TurnResumed { turn_id: turn.id }),
            vec![StateMutation::ResumeTurn { turn_id: turn.id }],
        )
    };
    let wait = || {
        commit(
            &h,
            StreamRef::session(b.session_id),
            DomainEvent::TurnWaiting(TurnWaiting {
                integration_id: None,
                paused: false,
                process_ids: Vec::new(),
                question_id: None,
                message_id: None,
                agent_ids: Vec::new(),
                remote_task_ids: Vec::new(),
                program_task_ids: Vec::new(),
                turn_id: turn.id,
                approval_ids: Vec::new(),
            }),
            vec![StateMutation::WaitTurn { turn_id: turn.id }],
        )
    };
    // Running: nothing to resume.
    assert!(matches!(
        resume().unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
    // A wait is not an ending, so `turn.completed` never carries it.
    assert!(matches!(
        complete(LoopOutcome::Waiting).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));

    wait().unwrap();
    assert!(
        matches!(wait().unwrap_err(), StoreError::InvalidTransition { .. }),
        "only a running turn stops to wait"
    );
    let waiting = session::get_turn(&h.db.reader().unwrap(), turn.id)
        .unwrap()
        .unwrap();
    assert_eq!(waiting.status, TurnStatus::Waiting);
    assert_eq!(waiting.completed_at, None, "a waiting turn has not ended");
    resume().unwrap();
    let resumed = session::get_turn(&h.db.reader().unwrap(), turn.id)
        .unwrap()
        .unwrap();
    assert_eq!(resumed.status, TurnStatus::Running);
    assert_eq!(resumed.completed_at, None, "a resumed turn has not stopped");

    complete(LoopOutcome::TurnComplete).unwrap();
    assert!(matches!(
        resume().unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
    assert!(
        matches!(
            complete(LoopOutcome::Failed).unwrap_err(),
            StoreError::InvalidTransition { .. }
        ),
        "a turn ends once"
    );
}

// A change set an agent of a session made names its diff, each file's content
// and its test output for a client attached to that session, whether or not an
// event of the session names them; another session's client reads none of them,
// nor anything the change set does not name, and a change set made in a view no
// agent owns is no session's.
#[test]
fn a_change_set_names_its_diff_contents_and_tests_to_its_own_session_alone() {
    let h = Harness::new();
    let b = h.bootstrap();
    let other = common::another(&h, &b);
    let target = root(&h, "/repo");
    create(&h, &target).unwrap();
    let mut owned = view(&h, &target);
    owned.owner_agent_id = Some(b.agent_id);
    create(&h, &owned).unwrap();
    let changeset = changeset_in(&h, &owned, &target);
    commit(
        &h,
        StreamRef::workspace(owned.id),
        DomainEvent::ChangeSetCreated(ChangeSetCreated::from(&changeset)),
        vec![StateMutation::InsertChangeSet(Box::new(changeset.clone()))],
    )
    .unwrap();
    let named = |artifact, session| {
        oath_store::artifact::named_in_session(&h.db.reader().unwrap(), artifact, session).unwrap()
    };
    let contents: Vec<ArtifactId> = changeset
        .file_changes
        .iter()
        .filter_map(|change| change.content_artifact_id)
        .collect();
    assert_eq!(contents.len(), 2);
    let all: Vec<ArtifactId> = std::iter::once(changeset.diff_artifact_id)
        .chain(contents.iter().copied())
        .chain(changeset.test_artifact_ids.iter().copied())
        .collect();
    for artifact in &all {
        assert!(
            named(*artifact, b.session_id),
            "{artifact} is its session's"
        );
        assert!(
            !named(*artifact, other.session_id),
            "{artifact} is not another's"
        );
    }
    assert!(
        !named(blob(&h, b"named by nothing"), b.session_id),
        "an artifact the change set does not name"
    );

    // A view no agent owns: its change set is no session's.
    let unowned = view(&h, &target);
    create(&h, &unowned).unwrap();
    let stray = changeset_in(&h, &unowned, &target);
    commit(
        &h,
        StreamRef::workspace(unowned.id),
        DomainEvent::ChangeSetCreated(ChangeSetCreated::from(&stray)),
        vec![StateMutation::InsertChangeSet(Box::new(stray.clone()))],
    )
    .unwrap();
    assert!(!named(stray.diff_artifact_id, b.session_id));
    assert!(!named(stray.test_artifact_ids[0], b.session_id));
}
