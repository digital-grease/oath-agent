//! Showing the model an image of its session (`artifact.view`).
//!
//! Under `artifact.read`, through the same broker, over the same artifacts
//! `artifact.read` reaches: one image this session's events reference,
//! whole, refused when it is not an image a model is shown, by its recorded
//! media type, its size, and then by what its bytes are.

use crate::common;

use std::sync::Arc;

use common::World;
use oath_core::artifact::{ArtifactKind, ArtifactRef, ArtifactRole};
use oath_core::event::{DomainEvent, NewEvent, StreamRef, UserMessageReceived};
use oath_core::ids::{ArtifactId, SessionId};
use oath_execution::capability::artifact::{
    ArtifactCapability, ArtifactReadRequest, ArtifactSearchRequest, LocalArtifacts,
};
use oath_execution::{CapabilityContext, CapabilityError};
use oath_store::StateMutation;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest};

/// A one-pixel PNG.
const PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x64, 0xF8, 0xCF, 0x50,
    0x0F, 0x00, 0x03, 0x86, 0x01, 0x80, 0x5A, 0x34, 0x7D, 0x6B, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

const SVG: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>fetch('//x')</script></svg>";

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

    /// `bytes` stored as `media_type`, and referenced by this session.
    fn image(&self, bytes: &[u8], media_type: &str) -> ArtifactId {
        let id = self.put(bytes, media_type);
        self.reference(self.world.session_id, id);
        id
    }

    fn put(&self, bytes: &[u8], media_type: &str) -> ArtifactId {
        self.store
            .put(bytes, PutRequest::new(ArtifactKind::Display, media_type))
            .unwrap()
            .id
    }

    /// An image of the session, classed `sensitivity`.
    fn classed(&self, sensitivity: oath_core::sensitivity::Sensitivity) -> ArtifactId {
        self.classed_and_shown(sensitivity, false)
    }

    /// The same, its person's yes letting a model be shown it where `by_yes`.
    fn classed_and_shown(
        &self,
        sensitivity: oath_core::sensitivity::Sensitivity,
        by_yes: bool,
    ) -> ArtifactId {
        let id = self
            .store
            .put(
                PNG,
                PutRequest::new(ArtifactKind::Blob, "image/png")
                    .sensitivity(sensitivity)
                    .shown_by_yes(by_yes),
            )
            .unwrap()
            .id;
        self.reference(self.world.session_id, id);
        id
    }

    /// An event of `session_id` that references `artifact_id`.
    fn reference(&self, session_id: SessionId, artifact_id: ArtifactId) {
        self.world
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    self.world.now(),
                    DomainEvent::UserMessageReceived(UserMessageReceived {
                        files: Vec::new(),
                        integration_prompt: None,
                        integration_prompt_answer: None,
                        content: oath_core::event::ContentRef::inline("a plot").unwrap(),
                        attachments: Vec::new(),
                    }),
                )
                .session(session_id)
                .artifact(ArtifactRef::new(artifact_id, ArtifactRole::Output))
                .build(),
                Vec::new(),
            )
            .unwrap();
    }

    /// Another session of the same person.
    fn other_session(&self) -> SessionId {
        let id: SessionId = self.world.ids.next_id();
        let now = self.world.now();
        self.world
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(id),
                    now,
                    DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                        session_id: id,
                        principal_id: self.world.principal_id,
                        parent_session_id: None,
                        fork_cursor: None,
                    }),
                )
                .build(),
                vec![StateMutation::InsertSession(Box::new(
                    oath_core::session::Session {
                        archived_from: None,
                        id,
                        principal_id: self.world.principal_id,
                        root_agent_id: None,
                        status: oath_core::session::SessionStatus::Active,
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
        id
    }

    fn view(&self, tool: &LocalArtifacts, id: ArtifactId) -> Result<(), CapabilityError> {
        let authorization = tool.authorize_read(&self.context)?;
        tool.view_authorized(&authorization, id, false).map(|_| ())
    }
}

// An image of the session is read whole, with what its bytes are, under
// `artifact.read`.
#[test]
fn a_sessions_image_is_viewed_whole_with_what_its_bytes_are() {
    let lab = Lab::new();
    let id = lab.image(PNG, "image/png");
    let tool = lab.tool(&["artifact.read"]);
    let authorization = tool.authorize_read(&lab.context).unwrap();
    let viewed = tool.view_authorized(&authorization, id, false).unwrap();
    assert_eq!(&*viewed.bytes, PNG);
    let oath_execution::capability::artifact::Sight::Image(facts) = &viewed.what else {
        panic!("{viewed:?}");
    };
    assert_eq!(facts.media_type, "image/png");
    assert_eq!((facts.width, facts.height), (1, 1));
    // As a list of bytes is written, and not one number, which its identity may hold.
    assert!(
        !format!("{viewed:?}").contains("137, 80, 78"),
        "no bytes in a log line"
    );
}

// The capability is `artifact.read`, decided by the same broker as
// every direct tool's; without it nothing is read.
#[test]
fn viewing_an_image_needs_artifact_read() {
    let lab = Lab::new();
    let id = lab.image(PNG, "image/png");
    let tool = lab.tool(&["filesystem.read"]);
    let error = lab.view(&tool, id).unwrap_err();
    assert!(error.is_denial(), "{error}");
}

// Only an artifact of the calling session. One another session's
// events reference is not found, as `artifact.read` has it, so nothing says it
// exists.
#[test]
fn another_sessions_image_is_not_found() {
    let lab = Lab::new();
    let other = lab.other_session();
    let theirs = lab.put(PNG, "image/png");
    lab.reference(other, theirs);
    let tool = lab.tool(&["artifact.read"]);
    let error = lab.view(&tool, theirs).unwrap_err();
    assert!(
        matches!(error, CapabilityError::InvalidArguments { .. }),
        "{error}"
    );
    assert!(error.to_string().contains("no artifact"), "{error}");
    // Named but never referenced by anyone is not found either.
    let loose = lab.put(PNG, "image/png");
    assert!(matches!(
        lab.view(&tool, loose).unwrap_err(),
        CapabilityError::InvalidArguments { .. }
    ));
}

// Adversarial: an SVG, which can carry script, is never shown: as itself,
// refused by its type; renamed as PNG, refused by its bytes, which begin as no
// PNG does.
#[test]
fn an_svg_renamed_as_png_is_refused_by_its_bytes() {
    let lab = Lab::new();
    let tool = lab.tool(&["artifact.read"]);
    let renamed = lab.image(SVG, "image/png");
    let error = lab.view(&tool, renamed).unwrap_err();
    assert!(
        matches!(error, CapabilityError::UnsupportedOperation { .. }),
        "{error}"
    );
    assert!(
        error.to_string().contains("recorded as image/png"),
        "{error}"
    );
    let svg = lab.image(SVG, "image/svg+xml");
    let error = lab.view(&tool, svg).unwrap_err();
    assert!(error.to_string().contains("image/svg+xml"), "{error}");
    let text = lab.image(b"plain words\n", "text/plain");
    assert!(lab.view(&tool, text).is_err());
}

// Adversarial: an image past the bound is refused by its record before a byte
// of it is read, and one whose content was purged is refused as no longer held.
#[test]
fn an_oversized_or_purged_image_is_refused() {
    let lab = Lab::new();
    let tool = lab.tool(&["artifact.read"]);
    let mut big = PNG.to_vec();
    big.resize(
        usize::try_from(oath_core::image::MAX_SOURCE_BYTES).unwrap() + 1,
        0,
    );
    let oversized = lab.image(&big, "image/png");
    let error = lab.view(&tool, oversized).unwrap_err();
    assert!(error.to_string().contains("above the"), "{error}");

    let purged = lab.image(PNG, "image/png");
    lab.store.purge_content(purged).unwrap();
    let error = lab.view(&tool, purged).unwrap_err();
    assert!(error.to_string().contains("no longer held"), "{error}");
}

// A child views only under the `artifact.read` its parent
// delegated it, never under the parent's own: a child given none is refused
// though its parent holds one, and one given it views what the session's events
// reference, as its parent would.
#[test]
fn a_child_views_only_under_what_its_parent_delegated_it() {
    use oath_core::capability::{GrantIssuer, GrantLifetime, GrantSubject, ResourceScope};
    let lab = Lab::new();
    let id = lab.image(PNG, "image/png");
    let w = &lab.world;
    let parent = w.host_grant("artifact.read");
    w.store_grant(&parent);
    let tool = LocalArtifacts::new(
        w.db.clone(),
        Arc::clone(&lab.store),
        Arc::new(w.broker(Vec::new())),
    );

    let unendowed = w.child_of(w.agent_id);
    let context = CapabilityContext {
        agent_id: unendowed,
        ..lab.context
    };
    let refused = tool.authorize_read(&context).unwrap_err();
    assert!(refused.is_denial(), "{refused}");

    let endowed = w.child_of(w.agent_id);
    let mut delegated = w.grant(
        "artifact.read",
        GrantLifetime::Task,
        GrantIssuer::Delegation {
            parent_grant_id: parent.id,
        },
    );
    delegated.subject = GrantSubject::Agent(endowed);
    delegated.parent_grant_id = Some(parent.id);
    delegated.resource_scope = ResourceScope::Workspace {
        workspace_id: w.workspace_id,
    };
    delegated.constraints.read_only = true;
    w.store_grant(&delegated);
    let context = CapabilityContext {
        agent_id: endowed,
        ..lab.context
    };
    let authorization = tool.authorize_read(&context).unwrap();
    let viewed = tool.view_authorized(&authorization, id, false).unwrap();
    assert_eq!(&*viewed.bytes, PNG);
    // And nothing of another session, as for its parent.
    let other = lab.other_session();
    let theirs = lab.put(PNG, "image/png");
    lab.reference(other, theirs);
    let authorization = tool.authorize_read(&context).unwrap();
    assert!(matches!(
        tool.view_authorized(&authorization, theirs, false)
            .unwrap_err(),
        CapabilityError::InvalidArguments { .. }
    ));
}

// An image classed `SENSITIVE` or `SECRET_ADJACENT` is refused, saying its
// class and why, to a view whose route does not reach its model on this host's
// network, and shown to one that does; a `NORMAL` one is shown either way.
#[test]
fn an_image_classed_to_stay_on_the_host_is_shown_only_to_a_route_on_the_host() {
    use oath_core::sensitivity::Sensitivity;
    let lab = Lab::new();
    let tool = lab.tool(&["artifact.read"]);
    let authorization = tool.authorize_read(&lab.context).unwrap();
    for (sensitivity, class) in [
        (Sensitivity::Sensitive, "SENSITIVE"),
        (Sensitivity::SecretAdjacent, "SECRET_ADJACENT"),
    ] {
        let id = lab.classed(sensitivity);
        let refused = tool.view_authorized(&authorization, id, false).unwrap_err();
        let CapabilityError::UnsupportedOperation { detail } = &refused else {
            panic!("{refused:?}");
        };
        assert!(detail.contains(&format!("classed {class}")), "{detail}");
        assert!(
            detail.contains("a loopback or a private address"),
            "{detail}"
        );
        let shown = tool.view_authorized(&authorization, id, true).unwrap();
        assert_eq!(&*shown.bytes, PNG);
    }
    let normal = lab.classed(Sensitivity::Normal);
    // And one its person said a model may be shown, which is sent nowhere else for it.
    let let_out = lab.classed_and_shown(Sensitivity::Sensitive, true);
    for (id, on_host) in [(normal, false), (normal, true), (let_out, false)] {
        let shown = tool.view_authorized(&authorization, id, on_host).unwrap();
        assert_eq!(&*shown.bytes, PNG);
    }
    let opened = tool
        .open_authorized(&authorization, let_out, false)
        .unwrap();
    assert!(opened.shown_by_yes && opened.sensitivity == Sensitivity::Sensitive);
    assert!(tool.read_to_send(&authorization, let_out, 1_000).is_err());
}

// A recording its person gave may be gigabytes: one is opened by a handle and none of it held,
// whatever its size, and what it holds is known by its record; one larger than anything else
// that is read has no lines to read or to look through, and is said to be looked at instead.
#[test]
fn a_recording_of_any_size_is_opened_by_a_handle_and_read_by_no_lines() {
    use std::io::Read as _;
    let lab = Lab::new();
    let tool = lab.tool(&["artifact.read"]);
    let authorization = tool.authorize_read(&lab.context).unwrap();
    let size = oath_core::look::MAX_FILE_BYTES + 1;
    let film = lab
        .store
        .put_from(
            &mut std::io::repeat(b'\n').take(size),
            PutRequest::new(ArtifactKind::Blob, "video/mp4"),
        )
        .unwrap();
    lab.reference(lab.world.session_id, film.id);
    let opened = tool
        .open_authorized(&authorization, film.id, false)
        .unwrap();
    assert!(matches!(
        opened.content,
        oath_execution::to_read::ToRead::Open(_)
    ));
    assert_eq!(opened.content.size(), size);
    assert_eq!(opened.content_hash, film.digest.to_string());
    let read = ArtifactReadRequest {
        artifact_id: film.id,
        first_line: Some(1),
        last_line: Some(2),
    };
    let search = ArtifactSearchRequest {
        artifact_id: film.id,
        query: "door".to_owned(),
        limit: None,
    };
    let again = || tool.authorize_read(&lab.context).unwrap();
    for refused in [
        tool.read_authorized(again(), &read).unwrap_err(),
        tool.search_authorized(again(), &search).unwrap_err(),
    ] {
        let said = refused.to_string();
        assert!(said.contains("look at it with artifact.view"), "{said}");
    }

    // Anything else past what is held is opened no more than it was.
    let log = lab
        .store
        .put_from(
            &mut std::io::repeat(b'\n').take(size),
            PutRequest::new(ArtifactKind::Blob, "application/octet-stream"),
        )
        .unwrap();
    lab.reference(lab.world.session_id, log.id);
    let refused = tool
        .open_authorized(&authorization, log.id, false)
        .unwrap_err();
    assert!(refused.to_string().contains("above the"), "{refused}");
}
