//! The context checkpoint store.
//!
//! A checkpoint commits with `context.checkpoint.created`, round trips with
//! its covered cut as a cursor, is ordered by sequence, and refuses what would
//! make a session's chain of checkpoints ambiguous or dangling.

use crate::common;

use common::Harness;
use oath_core::artifact::ArtifactKind;
use oath_core::checkpoint::{ContextCheckpoint, LedgerCursor};
use oath_core::event::{ContextCheckpointCreated, DomainEvent, EventEnvelope, NewEvent, StreamRef};
use oath_core::ids::{ArtifactId, ContextCheckpointId};
use oath_store::StateMutation;
use oath_store::StoreError;
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::context;

fn a_body(h: &Harness) -> ArtifactId {
    h.artifacts
        .put(
            b"{\"goal\":\"ship it\"}",
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .expect("store the body")
        .id
}

fn a_checkpoint(
    h: &Harness,
    b: &common::Bootstrap,
    sequence: u32,
    parent: Option<ContextCheckpointId>,
    through: &EventEnvelope,
    body: ArtifactId,
) -> ContextCheckpoint {
    ContextCheckpoint {
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: Some(b.task_id),
        agent_id: Some(b.agent_id),
        turn_id: None,
        sequence,
        parent_checkpoint_id: parent,
        covered_through: LedgerCursor::new(through.id, through.global_seq),
        body_artifact_id: body,
        created_at: h.now(),
    }
}

fn commit(h: &Harness, checkpoint: &ContextCheckpoint) -> Result<EventEnvelope, StoreError> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::session(checkpoint.session_id),
            h.now(),
            DomainEvent::ContextCheckpointCreated(ContextCheckpointCreated {
                checkpoint_id: checkpoint.id,
                sequence: checkpoint.sequence,
                covered_through_event_id: checkpoint.covered_through.event_id,
                body_artifact_id: checkpoint.body_artifact_id,
            }),
        )
        .id(h.world.next_id())
        .session(checkpoint.session_id)
        .build(),
        vec![StateMutation::InsertContextCheckpoint(Box::new(
            checkpoint.clone(),
        ))],
    )
}

// The record commits with its event, and its covered cut comes back as the
// cursor it was written as, both halves.
#[test]
fn a_checkpoint_round_trips_with_its_cursor() {
    let h = Harness::new();
    let b = h.bootstrap();
    let said = h
        .writer
        .commit(h.user_message(b.session_id, "first"), Vec::new())
        .unwrap();
    let checkpoint = a_checkpoint(&h, &b, 1, None, &said, a_body(&h));
    commit(&h, &checkpoint).unwrap();

    let reader = h.db.reader().unwrap();
    assert_eq!(
        context::get(&reader, checkpoint.id).unwrap(),
        Some(checkpoint.clone())
    );
    assert_eq!(
        context::latest(&reader, b.session_id).unwrap(),
        Some(checkpoint)
    );
}

// A session's checkpoints form one chain, ordered by sequence; the latest is
// the one compilation renders.
#[test]
fn checkpoints_chain_by_sequence_and_the_latest_is_the_last() {
    let h = Harness::new();
    let b = h.bootstrap();
    let first_said = h
        .writer
        .commit(h.user_message(b.session_id, "first"), Vec::new())
        .unwrap();
    let first = a_checkpoint(&h, &b, 1, None, &first_said, a_body(&h));
    commit(&h, &first).unwrap();
    let later_said = h
        .writer
        .commit(h.user_message(b.session_id, "later"), Vec::new())
        .unwrap();
    let second = a_checkpoint(&h, &b, 2, Some(first.id), &later_said, a_body(&h));
    commit(&h, &second).unwrap();

    let reader = h.db.reader().unwrap();
    let all = context::list(&reader, b.session_id).unwrap();
    assert_eq!(all, vec![first, second.clone()]);
    assert_eq!(
        context::latest(&reader, b.session_id).unwrap(),
        Some(second)
    );
}

// Two checkpoints with one sequence would make "the latest" ambiguous, and a
// later checkpoint without a parent would break the chain builds on.
#[test]
fn a_duplicate_sequence_or_a_missing_parent_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let said = h
        .writer
        .commit(h.user_message(b.session_id, "first"), Vec::new())
        .unwrap();
    let first = a_checkpoint(&h, &b, 1, None, &said, a_body(&h));
    commit(&h, &first).unwrap();

    let again = a_checkpoint(&h, &b, 1, None, &said, a_body(&h));
    assert!(matches!(
        commit(&h, &again).unwrap_err(),
        StoreError::AlreadyExists { .. }
    ));
    let orphan = a_checkpoint(&h, &b, 2, None, &said, a_body(&h));
    assert!(
        commit(&h, &orphan).is_err(),
        "a second checkpoint names its parent"
    );

    let reader = h.db.reader().unwrap();
    assert_eq!(context::list(&reader, b.session_id).unwrap(), vec![first]);
}

// The body is an artifact the event declares, so a checkpoint whose body was
// never stored is refused rather than recorded pointing at nothing.
#[test]
fn a_checkpoint_whose_body_is_not_stored_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let said = h
        .writer
        .commit(h.user_message(b.session_id, "first"), Vec::new())
        .unwrap();
    let checkpoint = a_checkpoint(&h, &b, 1, None, &said, h.world.next_id());
    assert!(commit(&h, &checkpoint).is_err());
    assert!(
        context::latest(&h.db.reader().unwrap(), b.session_id)
            .unwrap()
            .is_none()
    );
}
