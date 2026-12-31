//! Reading artifacts.
//!
//! A session reads, in bounded line ranges, the artifacts its own events
//! reference, under `artifact.read`; an artifact it can only name is not
//! found.

use crate::common;

use std::sync::Arc;

use common::World;
use oath_core::artifact::{ArtifactKind, ArtifactRef, ArtifactRole};
use oath_core::event::{DomainEvent, NewEvent, StreamRef, UserMessageReceived};
use oath_core::ids::ArtifactId;
use oath_execution::capability::artifact::{
    ArtifactCapability, ArtifactReadRequest, ArtifactSearchRequest, LocalArtifacts,
    MAX_ARTIFACT_LINES,
};
use oath_execution::{CapabilityContext, CapabilityError};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest};

struct Lab {
    world: World,
    store: Arc<dyn ArtifactStore>,
    context: CapabilityContext,
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let store: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .unwrap(),
        );
        let context = CapabilityContext {
            principal_id: world.principal_id,
            agent_id: world.agent_id,
            task_id: world.task_id,
            session_id: world.session_id,
            workspace_id: world.workspace_id,
            operation: None,
        };
        Self {
            world,
            store,
            context,
        }
    }

    fn tool(&self, granted: &[&str]) -> LocalArtifacts {
        let grants = granted
            .iter()
            .map(|c| {
                let mut grant = self.world.host_grant(c);
                grant.subject = oath_core::capability::GrantSubject::Agent(self.world.agent_id);
                grant
            })
            .collect();
        LocalArtifacts::new(
            self.world.db.clone(),
            Arc::clone(&self.store),
            Arc::new(self.world.broker(grants)),
        )
    }

    fn put(&self, text: &str) -> ArtifactId {
        self.store
            .put(
                text.as_bytes(),
                PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
            )
            .unwrap()
            .id
    }

    /// An event of this session that references `artifact_id`.
    fn reference(&self, artifact_id: ArtifactId) {
        self.world
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(self.world.session_id),
                    self.world.now(),
                    DomainEvent::UserMessageReceived(UserMessageReceived {
                        files: Vec::new(),
                        integration_prompt: None,
                        integration_prompt_answer: None,
                        content: oath_core::event::ContentRef::inline("see the log").unwrap(),
                        attachments: Vec::new(),
                    }),
                )
                .session(self.world.session_id)
                .artifact(ArtifactRef::new(artifact_id, ArtifactRole::Stdout))
                .build(),
                Vec::new(),
            )
            .unwrap();
    }
}

#[test]
fn a_session_reads_and_searches_what_its_events_reference_in_bounded_ranges() {
    let lab = Lab::new();
    let log: String = (1..=500).map(|n| format!("line {n}\n")).collect();
    let id = lab.put(&log);
    lab.reference(id);
    let tool = lab.tool(&["artifact.read"]);

    let authorization = tool.authorize_read(&lab.context).unwrap();
    let lines = tool
        .read_authorized(
            authorization,
            &ArtifactReadRequest {
                artifact_id: id,
                first_line: Some(10),
                last_line: None,
            },
        )
        .unwrap();
    assert_eq!(lines.first().unwrap().text, "line 10");
    assert_eq!(
        lines.len() as u64,
        MAX_ARTIFACT_LINES,
        "bounded, never whole"
    );

    let authorization = tool.authorize_read(&lab.context).unwrap();
    let hits = tool
        .search_authorized(
            authorization,
            &ArtifactSearchRequest {
                artifact_id: id,
                query: "line 42".into(),
                limit: None,
            },
        )
        .unwrap();
    assert!(hits.iter().any(|hit| hit.number == 42));
}

#[test]
fn an_artifact_this_session_never_referenced_is_not_found() {
    // Naming an identity is not reading it.
    let lab = Lab::new();
    let elsewhere = lab.put("someone else's secret\n");
    let tool = lab.tool(&["artifact.read"]);
    let authorization = tool.authorize_read(&lab.context).unwrap();
    let error = tool
        .read_authorized(
            authorization,
            &ArtifactReadRequest {
                artifact_id: elsewhere,
                first_line: None,
                last_line: None,
            },
        )
        .unwrap_err();
    assert!(
        matches!(error, CapabilityError::InvalidArguments { .. }),
        "{error}"
    );
    assert!(!error.to_string().contains("secret"));
}

#[test]
fn reading_an_artifact_needs_artifact_read() {
    let lab = Lab::new();
    let tool = lab.tool(&["filesystem.read"]);
    assert!(tool.authorize_read(&lab.context).unwrap_err().is_denial());
}

// A working-memory note's words are held in the artifact its call stored, and
// shown only to its own agent through its compilation. Referenced by the
// session though it is, that artifact is not readable or searchable as an
// artifact, by any agent.
#[test]
fn a_working_memory_notes_words_are_not_readable_as_an_artifact() {
    use oath_core::ids::OperationId;
    use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
    use oath_store::StateMutation;

    let lab = Lab::new();
    let words = lab.put("{\"kind\":\"PRIVATE_NOTE\",\"content\":\"zebra quartz\"}\n");
    let operation_id: OperationId = lab.world.ids.next_id();
    lab.world
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::operation(operation_id),
                lab.world.now(),
                DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
                    operation_id,
                    tool_name: "memory.note".into(),
                    arguments: oath_core::event::ContentRef::artifact(words, "a note's arguments")
                        .unwrap(),
                    place: None,
                }),
            )
            .session(lab.world.session_id)
            .build(),
            vec![StateMutation::InsertOperation(Box::new(Operation {
                id: operation_id,
                kind: "memory.note".into(),
                principal_id: lab.world.principal_id,
                agent_id: Some(lab.world.agent_id),
                task_id: Some(lab.world.task_id),
                status: OperationStatus::Requested,
                idempotency_key: None,
                recovery_strategy: RecoveryStrategy::NonIdempotentAmbiguous,
                input_ref: Some(words),
                output_ref: None,
                requested_at: lab.world.now(),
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
    let tool = lab.tool(&["artifact.read"]);

    let read = tool
        .read_authorized(
            tool.authorize_read(&lab.context).unwrap(),
            &ArtifactReadRequest {
                artifact_id: words,
                first_line: None,
                last_line: None,
            },
        )
        .unwrap_err();
    assert!(
        matches!(read, CapabilityError::InvalidArguments { .. }),
        "{read}"
    );
    assert!(!read.to_string().contains("zebra"));
    let search = tool
        .search_authorized(
            tool.authorize_read(&lab.context).unwrap(),
            &ArtifactSearchRequest {
                artifact_id: words,
                query: "zebra".into(),
                limit: None,
            },
        )
        .unwrap_err();
    assert!(!search.to_string().contains("zebra"));

    // While another artifact the same session references stays readable.
    let log = lab.put("an ordinary log\n");
    lab.reference(log);
    assert!(
        tool.read_authorized(
            tool.authorize_read(&lab.context).unwrap(),
            &ArtifactReadRequest {
                artifact_id: log,
                first_line: None,
                last_line: None,
            },
        )
        .is_ok()
    );
}
