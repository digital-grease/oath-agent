//! Reading artifacts.
//!
//! A session reads, in bounded line ranges, the artifacts its own events
//! reference, under `artifact.read`; an artifact it can only name is not
//! found.

mod common;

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
                        content: oath_core::event::ContentRef::inline("see the log").unwrap(),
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
