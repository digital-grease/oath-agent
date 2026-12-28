//! The records adds: a change set's pinned revision and excluded paths,
//! verifiers' verdicts, and messages between a parent and its children. Each is
//! written through the event writer and read back whole.

use crate::common;

use common::{Bootstrap, Harness};

use oath_core::agent::{
    AgentInstance, AgentLineage, AgentMessage, AgentResult, AgentResultStatus, AgentStatus,
    AgentUsage, MessagePriority, MessageReference, MessageType,
};
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::event::{
    AgentMessageRead, AgentMessageSent, ChangeSetCreated, ChangeSetRejected, ChangeSetVerified,
    DomainEvent, NewEvent, StreamRef, WorkspaceCreated,
};
use oath_core::ids::{AgentId, AgentMessageId, ArtifactId, ChangeSetId};
use oath_core::workspace::{
    ChangeSetStatus, ChangeSetVerification, FileChange, FileChangeKind, Verdict, Workspace,
    WorkspaceBackendKind, WorkspaceChangeSet, WorkspaceMode, WorkspaceStatus,
};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::{agent_message, changeset};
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

fn workspace(h: &Harness, parent: Option<&Workspace>) -> Workspace {
    let workspace = Workspace {
        id: h.world.next_id(),
        backend: if parent.is_some() {
            WorkspaceBackendKind::Copy
        } else {
            WorkspaceBackendKind::HostDirectory
        },
        host_path: parent.is_none().then(|| "/repo".to_owned()),
        base_ref: parent.map(|_| hash(9).to_string()),
        base_manifest_artifact_id: parent.map(|_| blob(h, b"{\"files\":{}}")),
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
    commit(
        h,
        StreamRef::workspace(workspace.id),
        DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
        vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
    )
    .unwrap();
    workspace
}

/// A stored change set from a view of a root, with one ignored path left out.
fn stored_changeset(h: &Harness) -> WorkspaceChangeSet {
    let target = workspace(h, None);
    let source = workspace(h, Some(&target));
    let changeset = WorkspaceChangeSet {
        id: h.world.next_id(),
        source_workspace_id: source.id,
        target_workspace_id: target.id,
        base_ref: source.base_ref.clone().unwrap(),
        file_changes: vec![FileChange {
            path: "src/lib.rs".into(),
            kind: FileChangeKind::Modified,
            base_hash: Some(hash(1)),
            target_hash: Some(hash(2)),
            executable: Some(false),
            content_artifact_id: Some(blob(h, b"lib")),
        }],
        diff_artifact_id: blob(h, b"--- a\n+++ b\n"),
        test_artifact_ids: Vec::new(),
        status: ChangeSetStatus::Created,
        reviewed_revision: None,
        excluded_paths: vec!["target/debug/app".into()],
        created_at: h.now(),
    };
    commit(
        h,
        StreamRef::workspace(source.id),
        DomainEvent::ChangeSetCreated(ChangeSetCreated::from(&changeset)),
        vec![StateMutation::InsertChangeSet(Box::new(changeset.clone()))],
    )
    .unwrap();
    changeset
}

/// A child of the session's root, stored, with a completed result.
fn verifier(h: &Harness, b: Bootstrap) -> (AgentInstance, AgentResult) {
    let instance = AgentInstance {
        restart_of: None,
        id: h.world.next_id(),
        profile_id: b.profile_id,
        principal_id: b.principal_id,
        session_id: b.session_id,
        task_id: b.task_id,
        lineage: AgentLineage::root(b.agent_id).child_of(b.agent_id),
        status: AgentStatus::Admitted,
        budget_id: None,
        workspace_id: None,
        created_at: h.now(),
        completed_at: None,
    };
    let result = AgentResult {
        id: h.world.next_id(),
        agent_id: Some(instance.id),
        remote_task_id: None,
        program_task_id: None,
        authority: oath_core::agent::AgentResult::CHILD_AUTHORITY,
        task_id: b.task_id,
        status: AgentResultStatus::Completed,
        summary: "the tests pass".into(),
        findings: Vec::new(),
        evidence: Vec::new(),
        artifacts: Vec::new(),
        changesets: Vec::new(),
        unresolved: Vec::new(),
        memory_proposals: Vec::new(),
        usage: AgentUsage::default(),
        artifact_id: blob(h, b"{\"summary\":\"the tests pass\"}"),
        created_at: h.now(),
    };
    h.writer
        .commit(
            h.user_message(b.session_id, "a verifier"),
            vec![
                StateMutation::InsertAgent(Box::new(instance.clone())),
                StateMutation::InsertAgentResult(Box::new(result.clone())),
            ],
        )
        .unwrap();
    (instance, result)
}

fn verify(
    h: &Harness,
    b: Bootstrap,
    changeset: &WorkspaceChangeSet,
    verdict: Verdict,
    revision: &str,
) -> Result<ChangeSetVerification, StoreError> {
    let (instance, result) = verifier(h, b);
    let verification = ChangeSetVerification {
        id: h.world.next_id(),
        changeset_id: changeset.id,
        verifier_agent_id: instance.id,
        program_task_id: None,
        result_id: result.id,
        verdict,
        target_revision: revision.into(),
        evidence: Vec::new(),
        created_at: h.now(),
    };
    commit(
        h,
        StreamRef::workspace(changeset.source_workspace_id),
        DomainEvent::ChangeSetVerified(ChangeSetVerified::from(&verification)),
        vec![StateMutation::RecordVerification(Box::new(
            verification.clone(),
        ))],
    )?;
    Ok(verification)
}

fn read(h: &Harness, id: ChangeSetId) -> WorkspaceChangeSet {
    changeset::get(&h.db.reader().unwrap(), id)
        .unwrap()
        .unwrap()
}

// What Git ignores is left out of a change set and listed, and a change set
// keeps that list through storage.
#[test]
fn a_change_set_keeps_the_paths_it_left_out() {
    let h = Harness::new();
    let _ = h.bootstrap();
    let changeset = stored_changeset(&h);
    let stored = read(&h, changeset.id);
    assert_eq!(stored.excluded_paths, vec!["target/debug/app".to_owned()]);
    assert_eq!(stored.reviewed_revision, None);
}

// A pass moves a change set to REVIEWED and pins the revision it was verified
// against; a later pass re-pins it, and every verdict is kept.
#[test]
fn a_pass_reviews_a_change_set_and_pins_the_revision_it_was_verified_against() {
    let h = Harness::new();
    let b = h.bootstrap();
    let changeset = stored_changeset(&h);
    let first = verify(&h, b, &changeset, Verdict::Pass, "blake3:aa").unwrap();
    let stored = read(&h, changeset.id);
    assert_eq!(stored.status, ChangeSetStatus::Reviewed);
    assert_eq!(stored.reviewed_revision.as_deref(), Some("blake3:aa"));

    // The target moved, and a second pass re-pins the reviewed change set.
    let second = verify(&h, b, &changeset, Verdict::Pass, "blake3:bb").unwrap();
    let stored = read(&h, changeset.id);
    assert_eq!(stored.status, ChangeSetStatus::Reviewed);
    assert_eq!(stored.reviewed_revision.as_deref(), Some("blake3:bb"));

    let reader = h.db.reader().unwrap();
    assert_eq!(
        changeset::verifications(&reader, changeset.id).unwrap(),
        vec![first, second]
    );
}

// A fail changes no status and pins nothing; it is recorded, so a publish can
// refuse a change set whose latest verdict is a fail.
#[test]
fn a_fail_is_recorded_and_changes_nothing() {
    let h = Harness::new();
    let b = h.bootstrap();
    let changeset = stored_changeset(&h);
    let failed = verify(&h, b, &changeset, Verdict::Fail, "blake3:aa").unwrap();
    let stored = read(&h, changeset.id);
    assert_eq!(stored.status, ChangeSetStatus::Created);
    assert_eq!(stored.reviewed_revision, None);
    assert_eq!(
        changeset::verifications(&h.db.reader().unwrap(), changeset.id).unwrap(),
        vec![failed]
    );
}

// A change set rejected while its verifier ran keeps its status; the pass that
// arrives after is recorded beside it and reviews nothing.
#[test]
fn a_pass_on_a_rejected_change_set_is_recorded_and_reviews_nothing() {
    let h = Harness::new();
    let b = h.bootstrap();
    let changeset = stored_changeset(&h);
    commit(
        &h,
        StreamRef::workspace(changeset.source_workspace_id),
        DomainEvent::ChangeSetRejected(ChangeSetRejected {
            changeset_id: changeset.id,
            reason: "the person rejected it".into(),
        }),
        vec![StateMutation::RejectChangeSet {
            changeset_id: changeset.id,
        }],
    )
    .unwrap();
    verify(&h, b, &changeset, Verdict::Pass, "blake3:aa").unwrap();
    let stored = read(&h, changeset.id);
    assert_eq!(stored.status, ChangeSetStatus::Rejected);
    assert_eq!(stored.reviewed_revision, None);
}

// One verdict per result: a verifier's result records one verdict.
#[test]
fn a_verifier_result_gives_one_verdict() {
    let h = Harness::new();
    let b = h.bootstrap();
    let changeset = stored_changeset(&h);
    let verdict = verify(&h, b, &changeset, Verdict::Pass, "blake3:aa").unwrap();
    let again = ChangeSetVerification {
        id: h.world.next_id(),
        ..verdict
    };
    assert!(matches!(
        commit(
            &h,
            StreamRef::workspace(changeset.source_workspace_id),
            DomainEvent::ChangeSetVerified(ChangeSetVerified::from(&again)),
            vec![StateMutation::RecordVerification(Box::new(again.clone()))],
        ),
        Err(StoreError::AlreadyExists { .. })
    ));
}

// A verdict on a change set nobody stored is refused rather than recorded.
#[test]
fn a_verdict_on_an_unknown_change_set_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let changeset = WorkspaceChangeSet {
        id: h.world.next_id(),
        ..stored_changeset(&h)
    };
    assert!(matches!(
        verify(&h, b, &changeset, Verdict::Pass, "blake3:aa"),
        Err(StoreError::NotFound { .. })
    ));
}

fn message(
    h: &Harness,
    b: Bootstrap,
    from: AgentId,
    to: AgentId,
    r#type: MessageType,
    priority: MessagePriority,
) -> AgentMessage {
    AgentMessage {
        id: h.world.next_id(),
        from_agent_id: Some(from),
        to_agent_id: Some(to),
        remote_task_id: None,
        program_task_id: None,
        task_id: b.task_id,
        r#type,
        body: format!("{type:?} at {priority:?}"),
        references: vec![MessageReference::Event(h.world.next_id())],
        in_reply_to: None,
        priority,
        read_at: None,
        created_at: h.now(),
    }
}

fn send(h: &Harness, message: &AgentMessage) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::agent(message.to_agent_id.expect("between agents")),
        DomainEvent::AgentMessageSent(AgentMessageSent::try_from(message).unwrap()),
        vec![StateMutation::InsertAgentMessage(Box::new(message.clone()))],
    )
}

fn mark_read(h: &Harness, message: &AgentMessage) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::agent(message.to_agent_id.expect("between agents")),
        DomainEvent::AgentMessageRead(AgentMessageRead {
            message_id: message.id,
        }),
        vec![StateMutation::MarkAgentMessageRead(message.id)],
    )
}

// A recipient's unread messages are compiled highest priority first and oldest
// first within a priority; one read is no longer unread.
#[test]
fn unread_messages_come_by_priority_then_age_and_leave_once_read() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (child, _) = verifier(&h, b);
    let low = message(
        &h,
        b,
        child.id,
        b.agent_id,
        MessageType::Status,
        MessagePriority::Low,
    );
    let normal = message(
        &h,
        b,
        child.id,
        b.agent_id,
        MessageType::Question,
        MessagePriority::Normal,
    );
    let high = message(
        &h,
        b,
        child.id,
        b.agent_id,
        MessageType::Blocked,
        MessagePriority::High,
    );
    let later_high = message(
        &h,
        b,
        child.id,
        b.agent_id,
        MessageType::Status,
        MessagePriority::High,
    );
    for sent in [&low, &normal, &high, &later_high] {
        send(&h, sent).unwrap();
    }
    let unread = agent_message::unread_for(&h.db.reader().unwrap(), b.agent_id).unwrap();
    let ids: Vec<AgentMessageId> = unread.iter().map(|m| m.id).collect();
    assert_eq!(ids, vec![high.id, later_high.id, normal.id, low.id]);
    assert_eq!(unread[0], high, "a message round trips whole");

    mark_read(&h, &high).unwrap();
    let reader = h.db.reader().unwrap();
    let ids: Vec<AgentMessageId> = agent_message::unread_for(&reader, b.agent_id)
        .unwrap()
        .iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(ids, vec![later_high.id, normal.id, low.id]);
    let first_read = agent_message::get(&reader, high.id)
        .unwrap()
        .unwrap()
        .read_at;
    assert!(first_read.is_some());
    drop(reader);

    // Read twice, it keeps the moment it was first read.
    h.clock.advance(std::time::Duration::from_secs(5));
    mark_read(&h, &high).unwrap();
    let again = agent_message::get(&h.db.reader().unwrap(), high.id)
        .unwrap()
        .unwrap()
        .read_at;
    assert_eq!(again, first_read);
    // Nobody else's messages are theirs.
    assert!(
        agent_message::unread_for(&h.db.reader().unwrap(), child.id)
            .unwrap()
            .is_empty()
    );
}

// An answer names the question it answers, which must be recorded; a question's
// answers are found from it.
#[test]
fn an_answer_names_a_recorded_question() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (child, _) = verifier(&h, b);
    let question = message(
        &h,
        b,
        child.id,
        b.agent_id,
        MessageType::Question,
        MessagePriority::Normal,
    );
    send(&h, &question).unwrap();

    let mut answer = message(
        &h,
        b,
        b.agent_id,
        child.id,
        MessageType::Answer,
        MessagePriority::Normal,
    );
    answer.in_reply_to = Some(question.id);
    send(&h, &answer).unwrap();
    assert_eq!(
        agent_message::answers_to(&h.db.reader().unwrap(), question.id).unwrap(),
        vec![answer]
    );

    let mut stray = message(
        &h,
        b,
        b.agent_id,
        child.id,
        MessageType::Answer,
        MessagePriority::Normal,
    );
    stray.in_reply_to = Some(h.world.next_id());
    assert!(matches!(
        send(&h, &stray),
        Err(StoreError::MissingReference { .. })
    ));
}

// A message's body is bounded, and a malformed message is refused before it is
// stored.
#[test]
fn a_malformed_message_is_refused_before_it_is_stored() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (child, _) = verifier(&h, b);
    let mut long = message(
        &h,
        b,
        child.id,
        b.agent_id,
        MessageType::Status,
        MessagePriority::Low,
    );
    long.body = "x".repeat(AgentMessage::MAX_BODY_BYTES + 1);
    assert!(matches!(send(&h, &long), Err(StoreError::Domain(_))));
    let mut to_self = message(
        &h,
        b,
        child.id,
        child.id,
        MessageType::Status,
        MessagePriority::Low,
    );
    to_self.to_agent_id = Some(child.id);
    assert!(matches!(send(&h, &to_self), Err(StoreError::Domain(_))));
    // A message from an agent nobody recorded names nothing.
    let stranger = message(
        &h,
        b,
        h.world.next_id(),
        b.agent_id,
        MessageType::Status,
        MessagePriority::Low,
    );
    assert!(matches!(
        send(&h, &stranger),
        Err(StoreError::MissingReference { .. })
    ));
}

// The table holds the message rules the domain holds, so a row the domain
// refuses cannot be stored even by a writer that skips the domain: a body of
// white space alone, and more than sixteen references.
#[test]
fn the_table_refuses_a_blank_body_and_too_many_references() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (child, _) = verifier(&h, b);
    let mut blank = message(
        &h,
        b,
        child.id,
        b.agent_id,
        MessageType::Status,
        MessagePriority::Low,
    );
    blank.body = " \n\t ".to_owned();
    assert!(matches!(send(&h, &blank), Err(StoreError::Domain(_))));
    let mut crowded = message(
        &h,
        b,
        child.id,
        b.agent_id,
        MessageType::Status,
        MessagePriority::Low,
    );
    crowded.references = (0..=AgentMessage::MAX_REFERENCES)
        .map(|_| MessageReference::Event(h.world.next_id()))
        .collect();
    assert!(matches!(send(&h, &crowded), Err(StoreError::Domain(_))));

    let raw = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    let insert = |body: &str, refs: &str| {
        raw.execute(
            "INSERT INTO agent_messages (id, from_agent_id, to_agent_id, task_id, type, body,
                                         refs, priority, created_at)
             VALUES (?1, ?2, ?3, ?4, 'STATUS', ?5, ?6, 'LOW', '2026-01-01T00:00:00Z')",
            rusqlite::params![
                h.world.next_id::<AgentMessageId>().to_string(),
                child.id.to_string(),
                b.agent_id.to_string(),
                b.task_id.to_string(),
                body,
                refs
            ],
        )
    };
    let refused = |result: rusqlite::Result<usize>| matches!(result, Err(e) if e.to_string().contains("CHECK constraint failed"));
    assert!(refused(insert(" \t\r\n ", "[]")), "a blank body");
    let seventeen = format!(
        "[{}]",
        vec!["{\"kind\":\"EVENT\",\"id\":\"e\"}"; 17].join(",")
    );
    assert!(refused(insert("words", &seventeen)), "seventeen references");
    let sixteen = format!(
        "[{}]",
        vec!["{\"kind\":\"EVENT\",\"id\":\"e\"}"; 16].join(",")
    );
    assert!(insert("words", &sixteen).is_ok(), "sixteen fit");
}
