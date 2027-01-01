//! Reading artifacts.
//!
//! An `ArtifactRef` is useless without a way to look inside it, puts
//! `artifact.read` and `artifact.search` in the first batch. Both are
//! authorized by `artifact.read` and reach only an artifact this session's
//! events reference: a session reads what its own work produced, not whatever
//! identity it can name.
//!
//! Content comes back in bounded line ranges, never whole.
//!
//! `artifact.view` is authorized by `artifact.read` too, and reaches the same
//! artifacts: one image of the session, whole, for the model to be shown, refused
//! when it is not an image a model is shown ([`oath_core::image`]): its media
//! type, its bytes, its size. A file of the workspace is looked at as it is read,
//! by [`super::filesystem`].

use std::sync::Arc;

use oath_core::capability::Capability;
use oath_core::ids::ArtifactId;
use oath_core::sensitivity::Sensitivity;
use oath_store::Database;
use oath_store::artifact::ArtifactStore;
use serde::{Deserialize, Serialize};

use super::{Authorization, CapabilityContext};
use crate::broker::CapabilityBroker;
use crate::error::{CapabilityError, CapabilityResult};
use crate::to_read::{HeldOpen, ToRead};

/// The most lines one read returns.
///
/// **Provisional.** A screen of a log; a caller wanting more reads on.
pub const MAX_ARTIFACT_LINES: u64 = 200;

/// The most hits one search returns. **Provisional**, as above.
pub const MAX_ARTIFACT_HITS: usize = 100;

fn read_capability() -> Capability {
    "artifact.read"
        .parse()
        .expect("artifact.read is a valid capability")
}

/// A line range of an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactReadRequest {
    /// Which artifact.
    pub artifact_id: ArtifactId,
    /// The first line, one-based. Defaults to 1.
    pub first_line: Option<u64>,
    /// The last line, inclusive.
    pub last_line: Option<u64>,
}

/// Lines of an artifact that contain a literal string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSearchRequest {
    /// Which artifact.
    pub artifact_id: ArtifactId,
    /// What to look for.
    pub query: String,
    /// The most hits to return.
    pub limit: Option<usize>,
}

/// One line of an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactLine {
    /// One-based.
    pub number: u64,
    /// Its text.
    pub text: String,
}

/// Reading artifacts, behind the broker.
pub trait ArtifactCapability: Send + Sync + std::fmt::Debug {
    /// Authorize reading artifacts (`artifact.read`).
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses.
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// A line range of an artifact this session's events reference.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does
    /// not cover it, and [`CapabilityError::InvalidArguments`] for an artifact
    /// this session cannot read or a range that is not one.
    fn read_authorized(
        &self,
        authorization: Authorization,
        request: &ArtifactReadRequest,
    ) -> CapabilityResult<Vec<ArtifactLine>>;

    /// Lines of an artifact this session's events reference that contain the
    /// query.
    ///
    /// # Errors
    ///
    /// As [`ArtifactCapability::read_authorized`].
    fn search_authorized(
        &self,
        authorization: Authorization,
        request: &ArtifactSearchRequest,
    ) -> CapabilityResult<Vec<ArtifactLine>>;

    /// The whole of a text artifact this session's events reference, to send
    /// it beyond the host, with its media type: refused for one classed to
    /// stay on the host, `SENSITIVE` or `SECRET_ADJACENT` (artifact store), one
    /// larger than `max_bytes`, and one that is not UTF-8 text, which the
    /// secret gate could not screen.
    ///
    /// # Errors
    ///
    /// As [`ArtifactCapability::read_authorized`], and
    /// [`CapabilityError::UnsupportedOperation`] for one that may not be sent.
    fn read_to_send(
        &self,
        authorization: &Authorization,
        artifact_id: ArtifactId,
        max_bytes: u64,
    ) -> CapabilityResult<ArtifactText> {
        let _ = (authorization, artifact_id, max_bytes);
        Err(CapabilityError::UnsupportedOperation {
            detail: "this host sends no artifact away".to_owned(),
        })
    }

    /// An image this session's events reference, whole, for `artifact.view`
    /// to show the model, itself or a copy where it is too large to be
    /// ([`oath_core::image::inspect_source`]): refused when its content is no longer held, and
    /// when it is not an image a model is shown, by its recorded media type and
    /// then by its bytes ([`oath_core::image`]); and one classed `SENSITIVE` or
    /// `SECRET_ADJACENT` refused unless `route_on_host`, the route whose answer
    /// called the view reaching its model at a loopback or a private address, or
    /// its person said a model may be shown it, before a byte of it is read. The default shows nothing, so a host that
    /// has not built it refuses.
    ///
    /// # Errors
    ///
    /// As [`ArtifactCapability::read_authorized`], and
    /// [`CapabilityError::UnsupportedOperation`], saying why, for one that
    /// may not be shown.
    fn view_authorized(
        &self,
        authorization: &Authorization,
        artifact_id: ArtifactId,
        route_on_host: bool,
    ) -> CapabilityResult<Viewed> {
        let _ = (authorization, artifact_id, route_on_host);
        Err(CapabilityError::UnsupportedOperation {
            detail: "this host shows the model no image".to_owned(),
        })
    }

    /// An artifact this session's events reference, whole, for `artifact.view` to
    /// show the model what it holds: refused when its content is no longer held or is
    /// more than [`crate::capability::filesystem::MAX_LOOKED_AT_BYTES`]; and one
    /// classed to stay on this host as [`Self::view_authorized`] refuses it. The
    /// default shows nothing, so a host that has not built it refuses.
    ///
    /// # Errors
    ///
    /// As [`Self::view_authorized`].
    fn open_authorized(
        &self,
        authorization: &Authorization,
        artifact_id: ArtifactId,
        route_on_host: bool,
    ) -> CapabilityResult<OpenedArtifact> {
        let _ = (authorization, artifact_id, route_on_host);
        Err(CapabilityError::UnsupportedOperation {
            detail: "this host shows the model no artifact".to_owned(),
        })
    }
}

/// An artifact of the session, read whole, or held open where it is a recording, for
/// `artifact.view` to show the model what it holds.
///
/// `Debug` is written by hand: it says how many bytes, never what they are.
#[derive(Clone)]
pub struct OpenedArtifact {
    /// What it is recorded as.
    pub media_type: String,
    /// How its record classes it, which what is made of it is classed as too.
    pub sensitivity: Sensitivity,
    /// Whether its person's yes lets a model be shown it wherever that model is,
    /// which what is made of it carries too.
    pub shown_by_yes: bool,
    /// What it holds.
    pub content: ToRead,
    /// Its content hash, as a read reports one.
    pub content_hash: String,
}

impl std::fmt::Debug for OpenedArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedArtifact")
            .field("media_type", &self.media_type)
            .field("sensitivity", &self.sensitivity)
            .field("shown_by_yes", &self.shown_by_yes)
            .field("bytes", &self.content.size())
            .finish()
    }
}

/// What `artifact.view` shows the model: an image, or a file for its provider to read,
/// whole and checked.
///
/// `Debug` is written by hand: it says how many bytes, never what they are.
#[derive(Clone, PartialEq, Eq)]
pub struct Viewed {
    /// The artifact.
    pub artifact_id: ArtifactId,
    /// What its bytes are.
    pub what: Sight,
    /// Its bytes.
    pub bytes: Arc<[u8]>,
    /// Whether it is to be shown at the finest detail its model's provider has.
    pub closely: bool,
}

/// What a model is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sight {
    /// An image: its media type and its size in pixels.
    Image(oath_core::image::ImageFacts),
    /// A file as itself, and what of it is meant.
    File(oath_core::look::Whole),
}

impl Viewed {
    /// An image.
    #[must_use]
    pub fn image(
        artifact_id: ArtifactId,
        facts: oath_core::image::ImageFacts,
        bytes: impl Into<Arc<[u8]>>,
    ) -> Self {
        Self {
            artifact_id,
            what: Sight::Image(facts),
            bytes: bytes.into(),
            closely: false,
        }
    }

    /// Its media type, without parameters.
    #[must_use]
    pub fn essence(&self) -> &str {
        match &self.what {
            Sight::Image(facts) => facts.media_type,
            Sight::File(whole) => &whole.essence,
        }
    }
}

impl std::fmt::Debug for Viewed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Viewed")
            .field("artifact_id", &self.artifact_id)
            .field("what", &self.what)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// Why an image classed `sensitivity` is not shown to the route a view was
/// called: what the refusal says after the artifact's identity.
fn sensitive_off_host(sensitivity: Sensitivity) -> String {
    format!(
        "is classed {}; shown only to a model this host reaches at a loopback or a private \
         address, and this session's current route does not reach its model there",
        sensitivity.name()
    )
}

/// A whole text artifact read to be sent beyond the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactText {
    /// The artifact.
    pub artifact_id: ArtifactId,
    /// Its media type.
    pub media_type: String,
    /// Its text.
    pub text: String,
}

/// The local implementation.
#[derive(Debug)]
pub struct LocalArtifacts {
    db: Arc<Database>,
    artifacts: Arc<dyn ArtifactStore>,
    broker: Arc<dyn CapabilityBroker>,
}

impl LocalArtifacts {
    /// Over `artifacts`, finding what a session may read in `db`.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        artifacts: Arc<dyn ArtifactStore>,
        broker: Arc<dyn CapabilityBroker>,
    ) -> Self {
        Self {
            db,
            artifacts,
            broker,
        }
    }

    /// Refuse an artifact this session's events do not reference. Not found
    /// rather than refused, so another session's artifact is not disclosed.
    /// A working-memory note's words are refused likewise: they are shown
    /// only to their own agent, through its compilation.
    fn readable(
        &self,
        context: &CapabilityContext,
        artifact_id: ArtifactId,
    ) -> CapabilityResult<()> {
        let reader = self.db.reader()?;
        let referenced =
            oath_store::artifact::referenced_in_session(&reader, artifact_id, context.session_id)?
                && !oath_store::repository::working_memory::holds_note(&reader, artifact_id)?;
        if referenced {
            Ok(())
        } else {
            Err(CapabilityError::InvalidArguments {
                detail: format!("no artifact {artifact_id} in this session"),
            })
        }
    }
}

impl LocalArtifacts {
    /// Whether an artifact of this session's may be read by its lines: one larger than is
    /// ever held, a recording its person gave, holds none.
    fn read_as_text(
        &self,
        authorization: &Authorization,
        artifact_id: ArtifactId,
    ) -> CapabilityResult<()> {
        use oath_store::artifact::ArtifactCatalog as _;
        authorization.require(&[read_capability()])?;
        self.readable(authorization.context(), artifact_id)?;
        let record = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(&self.db))
            .get(artifact_id)?;
        match record.filter(|record| record.size > oath_core::look::MAX_FILE_BYTES) {
            Some(record) => Err(CapabilityError::UnsupportedOperation {
                detail: format!(
                    "artifact {artifact_id} is {}, {} bytes: look at it with artifact.view",
                    record.mime_type, record.size
                ),
            }),
            None => Ok(()),
        }
    }

    /// The record of an artifact to be shown, of this session's and still held.
    fn recorded(
        &self,
        authorization: &Authorization,
        artifact_id: ArtifactId,
    ) -> CapabilityResult<oath_core::artifact::Artifact> {
        use oath_store::artifact::ArtifactCatalog as _;
        authorization.require(&[read_capability()])?;
        // Another session's artifact is not found, as `artifact.read` has
        // it, so nothing says it exists.
        self.readable(authorization.context(), artifact_id)?;
        let record = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(&self.db))
            .get(artifact_id)?
            .ok_or_else(|| CapabilityError::InvalidArguments {
                detail: format!("no artifact {artifact_id} in this session"),
            })?;
        if record.content_state == oath_core::artifact::ArtifactContentState::Purged {
            return Err(CapabilityError::UnsupportedOperation {
                detail: format!("artifact {artifact_id} is no longer held, its content purged"),
            });
        }
        Ok(record)
    }
}

impl ArtifactCapability for LocalArtifacts {
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[read_capability()])
    }

    fn read_to_send(
        &self,
        authorization: &Authorization,
        artifact_id: ArtifactId,
        max_bytes: u64,
    ) -> CapabilityResult<ArtifactText> {
        use oath_store::artifact::ArtifactCatalog as _;
        authorization.require(&[read_capability()])?;
        self.readable(authorization.context(), artifact_id)?;
        let refused = |why: String| CapabilityError::UnsupportedOperation {
            detail: format!("artifact {artifact_id} {why}"),
        };
        let record = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(&self.db))
            .get(artifact_id)?
            .ok_or_else(|| CapabilityError::InvalidArguments {
                detail: format!("no artifact {artifact_id} in this session"),
            })?;
        if record.sensitivity > Sensitivity::Normal {
            return Err(refused("is classed to stay on this host".to_owned()));
        }
        if record.size > max_bytes {
            return Err(refused(format!(
                "is {} bytes, above the {max_bytes} bytes an artifact sent away may be",
                record.size
            )));
        }
        let bytes = self.artifacts.get(artifact_id)?;
        if bytes.len() as u64 > max_bytes {
            return Err(refused(format!(
                "is above the {max_bytes} bytes an artifact sent away may be"
            )));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| refused("is not UTF-8 text, which could not be screened".to_owned()))?;
        Ok(ArtifactText {
            artifact_id,
            media_type: record.mime_type,
            text,
        })
    }

    fn open_authorized(
        &self,
        authorization: &Authorization,
        artifact_id: ArtifactId,
        route_on_host: bool,
    ) -> CapabilityResult<OpenedArtifact> {
        let record = self.recorded(authorization, artifact_id)?;
        let recorded = ["audio/", "video/"]
            .iter()
            .any(|kind| record.mime_type.starts_with(kind));
        let most = if recorded {
            oath_core::look::MAX_RECORDING_BYTES
        } else {
            crate::capability::filesystem::MAX_LOOKED_AT_BYTES
        };
        let refused = |why: String| CapabilityError::UnsupportedOperation {
            detail: format!("artifact {artifact_id} {why}"),
        };
        if record.size > most {
            return Err(refused(format!(
                "is {} bytes, above the {most} bytes of one that is looked at",
                record.size
            )));
        }
        if record.stays_on_host() && !route_on_host {
            return Err(refused(sensitive_off_host(record.sensitivity)));
        }
        let held = match recorded {
            true => self.artifacts.held_open(artifact_id)?,
            false => None,
        };
        let content = match held {
            Some(file) => HeldOpen::new(file)
                .map(ToRead::Open)
                .map_err(|error| refused(format!("could not be read: {error}")))?,
            None => self.artifacts.get(artifact_id)?.into(),
        };
        Ok(OpenedArtifact {
            media_type: record.mime_type,
            sensitivity: record.sensitivity,
            shown_by_yes: record.shown_by_yes,
            content,
            content_hash: record.digest.to_string(),
        })
    }

    fn view_authorized(
        &self,
        authorization: &Authorization,
        artifact_id: ArtifactId,
        route_on_host: bool,
    ) -> CapabilityResult<Viewed> {
        let refused = |why: String| CapabilityError::UnsupportedOperation {
            detail: format!("artifact {artifact_id} {why}"),
        };
        let record = self.recorded(authorization, artifact_id)?;
        // What it says it is, and its size, before a byte is read.
        if oath_core::image::viewable(&record.mime_type).is_none() {
            return Err(refused(
                oath_core::image::ImageRefusal::NotViewable {
                    media_type: record.mime_type,
                }
                .to_string(),
            ));
        }
        if record.size > oath_core::image::MAX_SOURCE_BYTES {
            return Err(refused(
                oath_core::image::ImageRefusal::TooLargeToCopy {
                    size: record.size,
                    side: None,
                }
                .to_string(),
            ));
        }
        // One classed to stay on the host is shown only to a model this host
        // reaches on its own network, by its record's class, before a byte is
        // read. A narrowing of where it goes, never an authorization: the read
        // was authorized above.
        if record.stays_on_host() && !route_on_host {
            return Err(refused(sensitive_off_host(record.sensitivity)));
        }
        // Then what its bytes are: the record is what a producer said, and
        // a producer may be the model's own code.
        let bytes = self.artifacts.get(artifact_id)?;
        let facts = oath_core::image::inspect_source(&record.mime_type, &bytes)
            .map_err(|refusal| refused(refusal.to_string()))?;
        Ok(Viewed::image(artifact_id, facts, bytes))
    }

    fn read_authorized(
        &self,
        authorization: Authorization,
        request: &ArtifactReadRequest,
    ) -> CapabilityResult<Vec<ArtifactLine>> {
        self.read_as_text(&authorization, request.artifact_id)?;
        let first = request.first_line.unwrap_or(1).max(1);
        let last = request.last_line.unwrap_or(first + MAX_ARTIFACT_LINES - 1);
        if last < first {
            return Err(CapabilityError::InvalidArguments {
                detail: "last_line comes before first_line".to_owned(),
            });
        }
        let last = last.min(first.saturating_add(MAX_ARTIFACT_LINES - 1));
        let hits = self.artifacts.lines(request.artifact_id, first, last)?;
        Ok(hits
            .into_iter()
            .map(|hit| ArtifactLine {
                number: hit.line_number,
                text: hit.text,
            })
            .collect())
    }

    fn search_authorized(
        &self,
        authorization: Authorization,
        request: &ArtifactSearchRequest,
    ) -> CapabilityResult<Vec<ArtifactLine>> {
        self.read_as_text(&authorization, request.artifact_id)?;
        if request.query.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "the query is empty".to_owned(),
            });
        }
        let limit = request
            .limit
            .unwrap_or(MAX_ARTIFACT_HITS)
            .clamp(1, MAX_ARTIFACT_HITS);
        let hits = self
            .artifacts
            .search(request.artifact_id, &request.query, limit)?;
        Ok(hits
            .into_iter()
            .map(|hit| ArtifactLine {
                number: hit.line_number,
                text: hit.text,
            })
            .collect())
    }
}
