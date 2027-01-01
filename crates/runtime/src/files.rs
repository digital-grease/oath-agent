//! Looking at a file: a picture, a document, a sheet, a recording, one of the session's
//! artifacts or a file of its folder.
//!
//! A picture of a kind every model takes is shown as it is, or a part or a copy of it
//! (`oath_inference::scale`), and without what its file says beside the picture. Anything
//! else is read by a program in a sandbox of its own ([`ReadsFiles`]), never by the host:
//! its words become an artifact of the session, each page, sheet or slide marked, so that
//! the place is found by `artifact.search` and read by `artifact.read`; and the part asked
//! for is shown as pictures, each an artifact of its own, where the model takes one.
//!
//! What a look's result says is what the file is, what of it is shown, by the numbers of
//! the whole, and what is not. Every word of the file's own is text from outside, and
//! stands in the result as such.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use oath_core::artifact::ArtifactKind;
use oath_core::ids::ArtifactId;
use oath_core::image::{ImageFacts, Region};
use oath_core::look::{
    Answer, Asked, Form, Found, Kind, MARK, Part, Refused, Show, TO_THE_LAST, UNSEEN, What, Whole,
    sniffed,
};
use oath_core::sensitivity::Sensitivity;
use oath_execution::Authorization;
use oath_execution::capability::artifact::{Sight, Viewed};
use oath_execution::error::CapabilityError;
use oath_execution::sandbox::reader::{ReaderError, ReadsFiles};
use oath_execution::to_read::ToRead;
use oath_store::artifact::{ArtifactStore, PutRequest};

use crate::tools::{MAX_FILE_OBSERVATION_BYTES, Success, ToolCatalog, ViewRoute};

/// The most pages, slides or frames shown at a time.
///
/// **Provisional**: what a person takes in at a sitting, and some thirty thousand tokens.
const PAGES_AT_ONCE: u32 = 20;

/// The most rows of a sheet shown at a time.
///
/// **Provisional**: far more than a result has room for as text; the rest is in the
/// sheet's words.
const ROWS_AT_ONCE: u32 = 500;

/// How long a page is drawn on its longer side, in pixels, and one looked at closely or a
/// part of one: what the smaller and the larger of the models that see read at.
const PAGE_SIDE: u32 = 1_568;
const CLOSE_SIDE: u32 = 2_576;

/// The media types that are only another name for bytes no one named.
const UNNAMED: &str = "application/octet-stream";

/// `artifact.view`'s arguments: an artifact, or a file of the workspace, and what of it to
/// show.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ViewRequest {
    artifact_id: Option<ArtifactId>,
    path: Option<String>,
    region: Option<Region>,
    #[serde(default)]
    closely: bool,
    pages: Option<String>,
    sheet: Option<String>,
    cells: Option<String>,
    from_seconds: Option<f64>,
    to_seconds: Option<f64>,
    frames_per_second: Option<f64>,
    /// What an artifact a person gave is called: the host's own look says it.
    called: Option<String>,
}

impl ViewRequest {
    /// It, naming one thing to look at, and a part of it as such a part is named.
    ///
    /// Only a look of the host's own, `hosts`, says what an artifact is called.
    pub(crate) fn checked(self, hosts: bool) -> Result<Self, CapabilityError> {
        let refused = |detail: &str| CapabilityError::InvalidArguments {
            detail: detail.to_owned(),
        };
        if self.called.is_some() && !hosts {
            return Err(refused("it takes no `called`"));
        }
        if self.artifact_id.is_some() == self.path.is_some() {
            return Err(refused(
                "name one thing to look at: an `artifact_id`, or the `path` of a file of the \
                 workspace",
            ));
        }
        self.numbered()?;
        for seconds in [self.from_seconds, self.to_seconds, self.frames_per_second] {
            if seconds.is_some_and(|seconds| !seconds.is_finite() || seconds < 0.0) {
                return Err(refused("a time is in seconds, from 0"));
            }
        }
        if let (Some(from), Some(to)) = (self.from_seconds, self.to_seconds)
            && from >= to
        {
            return Err(refused("`from_seconds` is before `to_seconds`"));
        }
        Ok(self)
    }

    /// The first and the last of the pages it names; the last not named is all after.
    fn numbered(&self) -> Result<Option<(u32, Option<u32>)>, CapabilityError> {
        let Some(asked) = &self.pages else {
            return Ok(None);
        };
        let refused = || CapabilityError::InvalidArguments {
            detail: format!("`pages` are numbers from 1, `5`, `3-7` or `3-`, not {asked:?}"),
        };
        let one = |said: &str| {
            said.trim()
                .parse::<u32>()
                .ok()
                .filter(|number| *number > 0)
                .ok_or_else(refused)
        };
        let (first, last) = match asked.split_once('-') {
            Some((first, "")) => (one(first)?, None),
            Some((first, last)) => (one(first)?, Some(one(last)?)),
            None => (one(asked)?, Some(one(asked)?)),
        };
        if last.is_some_and(|last| last < first) {
            return Err(refused());
        }
        Ok(Some((first, last)))
    }

    /// The file of the workspace it names, where it names one.
    pub(crate) fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// The artifact it names, where it names one.
    pub(crate) const fn artifact_id(&self) -> Option<ArtifactId> {
        self.artifact_id
    }

    /// Whether it is to be seen at the finest detail there is.
    pub(crate) const fn closely(&self) -> bool {
        self.closely
    }

    /// What an answer calls it.
    fn called(&self) -> String {
        match (&self.path, self.artifact_id) {
            (Some(path), _) => file_name(path).to_owned(),
            (None, Some(id)) => self.called.clone().unwrap_or_else(|| id.to_string()),
            (None, None) => "nothing".to_owned(),
        }
    }

    /// What it looks at, as its result names it.
    fn subject(&self) -> String {
        match (&self.path, self.artifact_id) {
            (Some(path), _) => path.clone(),
            (None, Some(id)) => self
                .called
                .clone()
                .unwrap_or_else(|| format!("artifact {id}")),
            (None, None) => "nothing".to_owned(),
        }
    }
}

/// What a host reads files from outside with, and what it has read of them.
#[derive(Debug)]
pub(crate) struct Files {
    reader: Arc<dyn ReadsFiles>,
    /// What writes down what is said in a recording, for a model that hears none.
    transcriber: crate::hearing::Transcriber,
    /// By a file's content, what it was found to be, and its words where it has any: read
    /// once, however many of its pages are looked at.
    known: Mutex<HashMap<String, Known>>,
}

#[derive(Debug, Clone)]
struct Known {
    found: Found,
    words: Option<Arc<str>>,
    /// Of a recording, which part's words they are.
    heard: Option<(u64, u64)>,
}

/// The most files remembered.
///
/// **Provisional.**
const REMEMBERED: usize = 32;

impl Files {
    /// Read by `reader`.
    pub(crate) fn new(
        reader: Arc<dyn ReadsFiles>,
        transcriber: crate::hearing::Transcriber,
    ) -> Self {
        Self {
            reader,
            transcriber,
            known: Mutex::new(HashMap::new()),
        }
    }

    /// Whether what is said in a recording is written down for a model that hears none.
    pub(crate) fn writes_down(&self) -> bool {
        self.transcriber.is_there()
    }

    /// What writes it down, while a deployment is held that does.
    fn hears(&self) -> Option<&crate::hearing::Transcriber> {
        Some(&self.transcriber).filter(|transcriber| transcriber.is_there())
    }

    pub(crate) fn reader(&self) -> &dyn ReadsFiles {
        self.reader.as_ref()
    }

    fn remembered(&self, content: &str) -> Option<Known> {
        self.known
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(content)
            .cloned()
    }

    fn remember(&self, content: String, known: Known) {
        let mut all = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= REMEMBERED {
            all.clear();
        }
        all.insert(content, known);
    }
}

/// What a look is at.
struct Source {
    content: ToRead,
    /// Its content hash.
    content_hash: String,
    /// What it is recorded as, for an artifact.
    media_type: Option<String>,
    /// Its name, which several kinds are told apart by.
    name: String,
    /// The artifact it is, or is kept as: none, of a recording looked at by its path, which
    /// may be gigabytes. What is shown of that is kept, and not the whole.
    artifact_id: Option<ArtifactId>,
    sensitivity: Sensitivity,
    /// Whether its person's yes lets a model be shown it wherever that model is.
    shown_by_yes: bool,
}

/// What a model is shown of a picture.
enum Shown {
    /// The picture as it is.
    AsItIs,
    /// Another, made of it: what it is, and its bytes.
    Written(ImageFacts, Vec<u8>),
}

/// What of a picture, `facts` and `bytes`, a model is shown: `region` of it where one is
/// asked for, a copy of one too large to be shown, and never what its file says beside
/// its picture.
fn as_shown(facts: ImageFacts, bytes: &[u8], region: Option<Region>) -> Result<Shown, String> {
    use oath_core::image::{Beside, beside, inspect};
    let copied = || {
        oath_inference::scale::copy(facts.media_type, bytes, region)
            .map(|copy| {
                Shown::Written(
                    ImageFacts {
                        media_type: copy.media_type,
                        width: copy.width,
                        height: copy.height,
                    },
                    copy.bytes.to_vec(),
                )
            })
            .map_err(|why| format!("cannot be shown: {why}"))
    };
    if region.is_some() || inspect(facts.media_type, bytes).is_err() {
        return copied();
    }
    match beside(facts.media_type, bytes) {
        Beside::Nothing => Ok(Shown::AsItIs),
        Beside::LeftOut(alone) => Ok(Shown::Written(facts, alone)),
        Beside::Unknown => copied(),
    }
}

/// What reads files for one look, and what bounds it: when it began, and what its turn tells
/// it to stop by.
#[derive(Debug, Clone)]
struct Reading<'f> {
    files: &'f Files,
    begun: std::time::Instant,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
}

/// The least time what reads a recording is given, whatever a look has taken before it.
///
/// **Provisional**: for what is asked where the first way came to nothing.
const AT_LEAST: std::time::Duration = std::time::Duration::from_secs(60);

impl Reading<'_> {
    /// What is `asked` of `content`, read in what is left of the look's time.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Cancelled`] where its turn has it stop first: what reads it
    /// is then ended.
    async fn read(
        &self,
        content: &ToRead,
        mut asked: Asked,
    ) -> Result<Result<(Answer, Vec<Vec<u8>>), ReaderError>, CapabilityError> {
        let left = oath_core::look::RECORDING_WITHIN.saturating_sub(self.begun.elapsed());
        asked.within = u64::try_from(left.max(AT_LEAST).as_millis()).ok();
        let mut stop = self.stop.clone();
        tokio::select! {
            biased;
            read = self.files.reader.read(content.clone(), &asked) => Ok(read),
            () = crate::asking::told_to_stop(&mut stop) => {
                Err(CapabilityError::Cancelled { outcome: None })
            }
        }
    }
}

/// What a look keeps as it goes: its artifacts, and which of them the model is shown.
struct Kept<'s> {
    store: &'s dyn ArtifactStore,
    sensitivity: Sensitivity,
    shown_by_yes: bool,
    artifacts: Vec<ArtifactId>,
    viewed: Vec<Arc<Viewed>>,
    /// What other models it asked were paid.
    spent: &'s mut Vec<oath_core::inference::Usage>,
}

impl Kept<'_> {
    /// Keep `bytes` as an artifact, classed as what they were made of is.
    fn put(&mut self, bytes: &[u8], media_type: &str) -> Result<ArtifactId, CapabilityError> {
        let kept = self.store.put(
            bytes,
            PutRequest::new(ArtifactKind::Blob, media_type)
                .sensitivity(self.sensitivity)
                .shown_by_yes(self.shown_by_yes),
        )?;
        self.artifacts.push(kept.id);
        Ok(kept.id)
    }

    /// Keep and show `bytes`, a file for the model's provider to read, as `whole` says.
    fn give(&mut self, whole: Whole, bytes: &[u8], closely: bool) -> Result<(), CapabilityError> {
        let artifact_id = self.put(bytes, &whole.media_type())?;
        self.show(Viewed {
            artifact_id,
            what: Sight::File(whole),
            bytes: Arc::from(bytes),
            closely,
        });
        Ok(())
    }

    fn show(&mut self, viewed: Viewed) {
        if !self.artifacts.contains(&viewed.artifact_id) {
            self.artifacts.push(viewed.artifact_id);
        }
        self.viewed.push(Arc::new(viewed));
    }
}

impl ToolCatalog {
    /// Show the model what `request` names, as its `route` takes it.
    ///
    /// What is shown is an artifact of its own wherever it is not the file as it is: a
    /// part cut out, a page drawn, a copy of a picture too large to be shown, or a
    /// picture without what its file says beside it. So the record holds what the model
    /// saw, and a call after a wait carries the same.
    pub(crate) async fn look(
        &self,
        authorization: &Authorization,
        request: &ViewRequest,
        route: ViewRoute,
        stop: Option<tokio::sync::watch::Receiver<bool>>,
        spent: &mut Vec<oath_core::inference::Usage>,
    ) -> Result<Success, CapabilityError> {
        let context = authorization.context();
        let asker = Asker {
            origin: crate::memory::Origin {
                principal_id: context.principal_id,
                project: Some(context.workspace_id),
                session_id: Some(context.session_id),
                task_id: Some(context.task_id),
                agent_id: Some(context.agent_id),
            },
            requested_by: context.operation.map(|operation| operation.requested_by),
        };
        let refused = |why: &str| CapabilityError::UnsupportedOperation {
            detail: format!("{} {why}", request.subject()),
        };
        let blind = || CapabilityError::UnsupportedOperation {
            detail: format!(
                "this session's current route does not accept IMAGE, so no image can be shown to \
                 it; {}'s line says what it is",
                request.subject()
            ),
        };
        let store = self
            .output_store()
            .ok_or_else(|| refused("cannot be shown: this host keeps no artifacts"))?;
        let files = self.files();
        // Before a byte of it is read, where nothing could come of it.
        if !route.takes_images && files.is_none() {
            return Err(blind());
        }
        let reading = files.map(|files| Reading {
            files,
            begun: std::time::Instant::now(),
            stop,
        });
        let mut again = false;
        loop {
            let (source, sources) = self
                .opened(authorization, request, route, store.as_ref())
                .await?;
            let mut kept = Kept {
                store: store.as_ref(),
                sensitivity: source.sensitivity,
                shown_by_yes: source.shown_by_yes,
                artifacts: match &request.path {
                    Some(_) => source.artifact_id.into_iter().collect(),
                    None => Vec::new(),
                },
                viewed: Vec::new(),
                spent: &mut *spent,
            };
            let line = match self.picture(&source, request, route, &mut kept).await? {
                Ok(line) => Ok(line),
                // No picture the host shows by itself.
                Err(why) => match &reading {
                    Some(reading) => read(reading, asker, &source, request, route, &mut kept)
                        .await?
                        .map_err(|unread| {
                            if route.takes_images {
                                refused(&unread.unwrap_or(why))
                            } else {
                                unread.map_or_else(blind, |unread| refused(&unread))
                            }
                        }),
                    None if route.takes_images => Err(refused(&why)),
                    None => Err(blind()),
                },
            };
            // What is written to as it is read may read as broken, and what another takes the
            // place of cannot be shown to its reader: once more, as it is now.
            if line.is_err() && source.content.has_changed() && !again {
                again = true;
                continue;
            }
            let mut line = line?;
            if source.content.was_written_to() {
                line.push_str(
                    "\nIt was written to while it was looked at: what is shown is how it was then.",
                );
            }
            let (artifacts, viewed) = (kept.artifacts, kept.viewed);
            let value = serde_json::json!({ "artifacts": artifacts });
            let mut success = Success::text(line)
                .bounded_at(MAX_FILE_OBSERVATION_BYTES)
                .with_value(&value)
                .with_sources(sources);
            success.artifacts = artifacts;
            success.viewed = viewed;
            success.spent = std::mem::take(spent);
            return Ok(success);
        }
    }

    /// What `request` names, opened, and the file of the workspace it is where it is one.
    async fn opened(
        &self,
        authorization: &Authorization,
        request: &ViewRequest,
        route: ViewRoute,
        store: &dyn ArtifactStore,
    ) -> Result<(Source, Vec<oath_core::context::SourceFile>), CapabilityError> {
        match (&request.path, request.artifact_id) {
            (Some(path), _) => {
                let file = self
                    .filesystem()
                    .open_to_look_authorized(authorization, path)
                    .await?;
                let artifact_id = match &file.content {
                    ToRead::Bytes(bytes) => {
                        let media_type = oath_core::image::sniff(bytes).unwrap_or(UNNAMED);
                        let request = PutRequest::new(ArtifactKind::Blob, media_type);
                        Some(store.put(bytes, request)?.id)
                    }
                    ToRead::Open(_) => None,
                };
                let source = Source {
                    content: file.content,
                    content_hash: file.content_hash.clone(),
                    media_type: None,
                    name: path.clone(),
                    artifact_id,
                    // Read for the model by its own authority.
                    sensitivity: Sensitivity::Normal,
                    shown_by_yes: false,
                };
                let named = oath_core::context::SourceFile {
                    path: file.path,
                    content_hash: file.content_hash,
                };
                Ok((source, vec![named]))
            }
            (None, Some(artifact_id)) => {
                let opened = self.artifact_capability().open_authorized(
                    authorization,
                    artifact_id,
                    route.on_host,
                )?;
                let source = Source {
                    content: opened.content,
                    content_hash: opened.content_hash,
                    media_type: Some(opened.media_type),
                    name: request.called.clone().unwrap_or_default(),
                    artifact_id: Some(artifact_id),
                    sensitivity: opened.sensitivity,
                    shown_by_yes: opened.shown_by_yes,
                };
                Ok((source, Vec::new()))
            }
            (None, None) => Err(CapabilityError::InvalidArguments {
                detail: "nothing is named to look at".to_owned(),
            }),
        }
    }

    /// Show `source` as a picture the host shows by itself: the line that says so, or why
    /// it is none.
    async fn picture(
        &self,
        source: &Source,
        request: &ViewRequest,
        route: ViewRoute,
        kept: &mut Kept<'_>,
    ) -> Result<Result<String, String>, CapabilityError> {
        if !route.takes_images {
            return Ok(Err(
                "cannot be shown to a model that takes no image".to_owned()
            ));
        }
        let declared = source
            .media_type
            .as_deref()
            .filter(|declared| *declared != UNNAMED)
            .or_else(|| oath_core::image::sniff(source.content.head()));
        let (Some(declared), ToRead::Bytes(bytes), Some(artifact_id)) =
            (declared, &source.content, source.artifact_id)
        else {
            return Ok(Err("is no picture a model is shown".to_owned()));
        };
        let of = match oath_core::image::inspect_source(declared, bytes) {
            Ok(facts) => facts,
            Err(refusal) => return Ok(Err(refusal.to_string())),
        };
        let (region, held) = (request.region, Arc::clone(bytes));
        let shown = tokio::task::spawn_blocking(move || as_shown(of, &held, region))
            .await
            .map_err(|error| CapabilityError::UnsupportedOperation {
                detail: error.to_string(),
            })?;
        let (facts, mut viewed) = match shown {
            Ok(Shown::AsItIs) => (of, Viewed::image(artifact_id, of, Arc::clone(bytes))),
            Ok(Shown::Written(facts, bytes)) => {
                let artifact_id = kept.put(&bytes, facts.media_type)?;
                (facts, Viewed::image(artifact_id, facts, bytes))
            }
            Err(why) => return Ok(Err(why)),
        };
        viewed.closely = request.closely;
        let line = viewed_line(request, of, facts, viewed.artifact_id);
        kept.show(viewed);
        Ok(Ok(line))
    }
}

/// What a look at a picture says, in every context that carries it: what the picture is,
/// `of`, whole, and what of it is shown.
fn viewed_line(
    request: &ViewRequest,
    of: ImageFacts,
    facts: ImageFacts,
    artifact_id: ArtifactId,
) -> String {
    let mut line = format!(
        "{}: {}, {}x{} pixels, viewed.",
        request.subject(),
        of.media_type,
        of.width,
        of.height
    );
    match request.region {
        Some(region) => {
            let [left, top, width, height] = region.into();
            line.push_str(&format!(
                " Shown: its part [{left}, {top}, {width}, {height}], in thousandths, at {}x{} \
                 pixels, artifact {}.",
                facts.width, facts.height, artifact_id
            ));
        }
        None if (facts.width, facts.height) != (of.width, of.height) => line.push_str(&format!(
            " Shown: a copy at {}x{} pixels, artifact {}; ask for a region of it to see a part \
             at its own size.",
            facts.width, facts.height, artifact_id
        )),
        None if request.path.is_some() => {
            line.push_str(&format!(" It is artifact {}.", artifact_id));
        }
        None => {}
    }
    line.push_str(STAYS);
    line
}

/// What is said of how long images shown are seen.
const STAYS: &str = " It stays with this result while the turn has room for it.";

/// How a file is shown to a route's model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// As pictures of its parts, and as words.
    Drawn,
    /// As a PDF of the pages asked for, for its provider to read.
    Pdf,
    /// As itself, for its provider to read.
    Itself,
    /// As the part of a video asked for, cut out and made small, for its provider to read.
    Clip,
    /// As the sound asked for, made small.
    Voice,
    /// As the sound asked for, as it is: where nothing here makes it small.
    Heard,
}

impl Way {
    /// Whether it is sound alone that is given.
    const fn is_sound(self) -> bool {
        matches!(self, Self::Voice | Self::Heard)
    }
}

/// What a part cut out of a recording is: sound made small, and moving pictures with theirs.
const VOICE: &str = "audio/mp4";
const CLIPS: [&str; 2] = ["video/mp4", "video/webm"];

/// How large a part of a video is made, on its longer side in pixels, and one looked at
/// closely.
///
/// **Provisional**: no smaller than what the providers that read one scale it to.
const CLIP_SIDE: u32 = 768;
const CLOSE_CLIP_SIDE: u32 = 2 * CLIP_SIDE;

/// How many frames of a thousand seconds a part of a video has unasked, and the most.
const FRAMES: u32 = 1_000;
const MOST_FRAMES: u32 = 24_000;

/// What a second of sound made small is, in bytes, with what holds it.
const VOICE_BYTES: u64 = 4_400;

/// The most of a recording or a video shown where no end is named, in thousandths of a
/// second.
///
/// **Provisional**: some twenty thousand tokens of sound.
const HEARD_AT_ONCE: u64 = 10 * 60 * 1_000;

/// How many samples a second of sound are sent, each of two bytes: what speech is
/// understood at, and all the providers keep of it.
const SAMPLES: u32 = 16_000;

/// The most of a recording written down where no end is named, in thousandths of a second.
///
/// **Provisional**: an hour, a meeting. Its words are searched and read as a document's are,
/// so more of it costs the model nothing until it reads on.
const WRITTEN_AT_ONCE: u64 = 60 * 60 * 1_000;

/// What the words of a page are taken to cost of a model's input, before they are read.
///
/// **Provisional**: a page of some three thousand letters.
const PAGE_WORDS_TOKENS: u64 = 1_000;

/// What `cost` says a page drawn takes of a model's input, and one drawn to be looked at
/// closely.
pub(crate) fn page_tokens(cost: impl Fn(&oath_core::context::Attachment) -> u64) -> (u64, u64) {
    let page = |side: u32, closely| {
        cost(&oath_core::context::Attachment {
            artifact_id: ArtifactId::generate(),
            modality: oath_core::inference::Modality::Image,
            mime_type: "image/png".to_owned(),
            sensitivity: Sensitivity::Normal,
            shown_by_yes: false,
            // As an A4 sheet's sides are to each other.
            pixels: Some(oath_core::image::Pixels {
                width: side * 70 / 99,
                height: side,
            }),
            closely,
            whole: None,
        })
    };
    (page(PAGE_SIDE, false), page(CLOSE_SIDE, true))
}

/// The most of a file one look shows a route's model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fits {
    /// In pages, slides or frames.
    pages: u32,
    /// Of a recording, in thousandths of a second.
    millis: u64,
}

impl Fits {
    /// What fits `route` shown a `way`, looked at `closely` or not, of a file of the kind
    /// `essence`.
    fn of(way: Way, route: ViewRoute, closely: bool, essence: &str, frames: u32) -> Self {
        let files = route.files;
        let (drawn, closer) = route.page_tokens;
        let within = |cost: u64| {
            route
                .room
                .map_or(u64::MAX, |room| (room / cost.max(1)).max(1))
        };
        let most = match way {
            Way::Drawn => None,
            Way::Pdf => files.pdf,
            Way::Heard | Way::Voice => files.sound,
            Way::Clip => files.video,
            Way::Itself if essence.starts_with("video/") => files.video,
            Way::Itself if essence.starts_with("audio/") => files.sound,
            Way::Itself => files.office,
        };
        let Some(most) = most else {
            let pages = within(if closely { closer } else { drawn });
            return Self {
                pages: u32::try_from(pages).unwrap_or(u32::MAX),
                millis: u64::MAX,
            };
        };
        let pages = within(most.tokens + PAGE_WORDS_TOKENS).min(u64::from(most.pages));
        let often = match way {
            Way::Clip | Way::Itself => u64::from(frames.div_ceil(FRAMES)),
            _ => 1,
        };
        let mut millis = within(most.tokens * often)
            .saturating_mul(1_000)
            .min(most.millis);
        let second = match way {
            Way::Heard => 2 * u64::from(SAMPLES),
            Way::Voice => VOICE_BYTES,
            _ => 0,
        };
        if let Some(seconds) = most.bytes.checked_div(second) {
            millis = millis.min(seconds * 1_000);
        }
        Self {
            pages: u32::try_from(pages).unwrap_or(u32::MAX),
            millis,
        }
    }
}

/// How `source`, a file of the kind `essence`, is best shown by `route`.
fn way(essence: Option<&str>, source: &Source, request: &ViewRequest, route: ViewRoute) -> Way {
    use oath_core::inference::Modality;
    let files = route.files;
    // A part of a page is a picture of it.
    let Some(essence) = essence.filter(|_| request.region.is_none()) else {
        return Way::Drawn;
    };
    let takes = |most: Option<oath_inference::files::Most>| {
        most.is_some_and(|most| most.takes(essence, source.content.size(), 0, 0))
    };
    let knows = |most: Option<oath_inference::files::Most>, kind| {
        most.is_some_and(|most| most.kinds.contains(&kind))
    };
    let sheet = essence.contains("sheet") || essence == "application/vnd.ms-excel";
    match Whole::modality_of(essence) {
        Some(Modality::Document) if !sheet => {
            if takes(files.office) {
                Way::Itself
            // A page's finest detail is a picture's.
            } else if files.pdf.is_some() && !(request.closely && route.takes_images) {
                Way::Pdf
            } else {
                Way::Drawn
            }
        }
        // The part that is meant, made small, and nothing else the whole of it says.
        Some(Modality::Audio) if knows(files.sound, VOICE) => Way::Voice,
        Some(Modality::Video) if knows(files.video, CLIPS[0]) => Way::Clip,
        _ => uncut(essence, source, route),
    }
}

/// How `source`, a recording or a video of the kind `essence`, is best shown by `route` where
/// nothing here cuts a part out of it.
fn uncut(essence: &str, source: &Source, route: ViewRoute) -> Way {
    use oath_core::inference::Modality;
    let files = route.files;
    let takes = |most: Option<oath_inference::files::Most>| {
        files.parts && most.is_some_and(|most| most.takes(essence, source.content.size(), 0, 0))
    };
    match Whole::modality_of(essence) {
        Some(Modality::Audio) if takes(files.sound) => Way::Itself,
        Some(Modality::Audio) if files.sound.is_some() => Way::Heard,
        Some(Modality::Video) if takes(files.video) => Way::Itself,
        _ => Way::Drawn,
    }
}

/// Have `source` read, and what `request` asks for of it shown: what the look says, or
/// why nothing came of it, in no words where only a picture could have.
async fn read(
    reading: &Reading<'_>,
    asker: Asker,
    source: &Source,
    request: &ViewRequest,
    route: ViewRoute,
    kept: &mut Kept<'_>,
) -> Result<Result<String, Option<String>>, CapabilityError> {
    let files = reading.files;
    let known = files.remembered(&source.content_hash);
    let essence = sniffed(source.content.head(), &source.name).map(|(_, essence)| essence);
    let often = request.frames_per_second.map_or(FRAMES, |often| {
        ((often * f64::from(FRAMES)) as u32).clamp(1, MOST_FRAMES)
    });
    let mut way = way(essence, source, request, route);
    let mut words = known.as_ref().and_then(|known| known.words.clone());
    let mut was_known = known.is_some();
    let mut cells = None;
    let mut shown = Vec::new();
    let mut lost: Vec<String> = Vec::new();
    // Whether its sound was asked for, and what a file was found to be whose frames are
    // given.
    let (mut listened, mut drawn) = (false, None);
    // When in it what was cut out of it begins.
    let mut begins_at = None;
    let found = loop {
        listened |= way.is_sound();
        let fits = Fits::of(
            way,
            route,
            request.closely,
            essence.unwrap_or_default(),
            often,
        );
        let fits = (fits, often);
        let asked = asked(source, request, route, way, fits, known.as_ref(), was_known)?;
        let (found, given) = match reading.read(&source.content, asked).await? {
            Ok((Answer::Found(found), given)) => (found, given),
            Ok((Answer::Refused(refused), _)) => {
                let needs = matches!(refused, Refused::Needs { .. });
                let fails =
                    needs || matches!(refused, Refused::Damaged { .. } | Refused::TooMuch { .. });
                // Nothing here makes its sound small: it goes as it is, whole where nothing
                // could have, and as samples, which say nothing else, where that failed.
                if way == Way::Voice && fails {
                    way = match essence {
                        Some(essence) if needs && drawn.is_none() => uncut(essence, source, route),
                        _ => Way::Heard,
                    };
                    continue;
                }
                // Its sound cannot be had: its frames can.
                if let Some(drawn) = drawn.take() {
                    lost.push(format!("its sound: it {refused}"));
                    break drawn;
                }
                match way {
                    // Its pages can be drawn where they cannot be cut out, and so can frames of
                    // a video where no part of it can.
                    Way::Pdf | Way::Clip if fails && !(way == Way::Clip && needs) => {
                        way = Way::Drawn;
                        continue;
                    }
                    Way::Clip if needs => {
                        way = uncut(essence.unwrap_or_default(), source, route);
                        continue;
                    }
                    // What this machine reads nothing of, its model's provider may.
                    Way::Itself if needs => break unread(essence.unwrap_or_default(), source),
                    Way::Heard if needs && route.takes_images => way = Way::Drawn,
                    Way::Drawn
                        if needs
                            && !listened
                            && route.files.sound.is_some()
                            && essence.is_some_and(|essence| essence.starts_with("video/")) =>
                    {
                        way = Way::Heard;
                    }
                    _ => return Ok(Err(Some(refused.to_string()))),
                }
                lost.push(format!("all of it: it {refused}"));
                continue;
            }
            Err(error @ (ReaderError::Unavailable(_) | ReaderError::Unread(_))) => {
                return Ok(Err(Some(format!("could not be read: {error}"))));
            }
        };
        let mut too_large = false;
        for (one, bytes) in found.given.iter().zip(given) {
            match one.what {
                What::Words => {
                    let said = String::from_utf8_lossy(&bytes);
                    if !said.trim().is_empty() {
                        words = Some(Arc::from(said));
                    }
                }
                // Asked for only as a file is given.
                What::Unlocked => {}
                What::Cells => cells = Some(String::from_utf8_lossy(&bytes).into_owned()),
                // What a sandbox drew of a stranger's file is checked as any image is.
                What::Page { .. } | What::Picture { .. } => {
                    if let Some((facts, bytes)) = checked(&one.media_type, bytes) {
                        let artifact_id = kept.put(&bytes, facts.media_type)?;
                        let mut viewed = Viewed::image(artifact_id, facts, bytes);
                        viewed.closely = request.closely;
                        kept.show(viewed);
                        shown.push(one.what);
                    }
                }
                What::Pdf { first, last } => {
                    let pages = last - first + 1;
                    let size = bytes.len() as u64;
                    if !route
                        .files
                        .pdf
                        .is_some_and(|most| most.takes("application/pdf", size, pages, 0))
                    {
                        too_large = true;
                        continue;
                    }
                    let said = words.as_deref().map(|words| {
                        between(found.kind, words, Some(first), Some(last)).len() as u64
                    });
                    let whole = Whole {
                        essence: "application/pdf".to_owned(),
                        name: named(source, "pdf"),
                        pages: Some(pages),
                        words: said,
                        millis: None,
                        part: Part::default(),
                        begins: Some(first),
                        begins_at: None,
                    };
                    kept.give(whole, &bytes, request.closely)?;
                    shown.push(one.what);
                }
                What::Sound { from, until } | What::Clip { from, until } => {
                    // What a sandbox made of a stranger's file is one of these or nothing.
                    let clip = matches!(one.what, What::Clip { .. });
                    let (ending, most) = match one.media_type.as_str() {
                        "audio/wav" if !clip => ("wav", route.files.sound),
                        VOICE if !clip => ("m4a", route.files.sound),
                        "video/mp4" if clip => ("mp4", route.files.video),
                        "video/webm" if clip => ("webm", route.files.video),
                        _ => continue,
                    };
                    if !most.is_some_and(|most| most.takes(&one.media_type, one.bytes, 0, 0)) {
                        too_large = true;
                        continue;
                    }
                    begins_at = Some(from);
                    let whole = Whole {
                        essence: one.media_type.clone(),
                        name: named(source, ending),
                        pages: None,
                        words: None,
                        millis: Some(until.saturating_sub(from)),
                        part: Part {
                            frames: Some(often).filter(|often| clip && *often != FRAMES),
                            ..Part::default()
                        },
                        begins: None,
                        begins_at: Some(from).filter(|from| *from > 0),
                    };
                    kept.give(whole, &bytes, clip && request.closely)?;
                    shown.push(one.what);
                    if found.millis.is_some_and(|millis| until < millis) && !ends_at(request, until)
                    {
                        lost.push(after(until));
                    }
                }
            }
        }
        was_known = true;
        for left in &found.lost {
            if !lost.contains(left) {
                lost.push(left.clone());
            }
        }
        // What is heard in it is past what one call carries: its frames are not.
        if too_large && let Some(drawn) = drawn.take() {
            lost.push("its sound: it is more than a call carries".to_owned());
            break drawn;
        }
        // A document past what one call carries, and a video by a name of sound's.
        let is_a_video = found.kind == Kind::Video;
        if way != Way::Drawn
            && (too_large
                || is_a_video
                    && (way == Way::Itself || way.is_sound() && drawn.is_none())
                    && !essence.is_some_and(|essence| essence.starts_with("video/")))
        {
            way = Way::Drawn;
            continue;
        }
        // One whose provider sees no video is frames of it, and what is heard in it.
        if matches!(found.kind, Kind::Video | Kind::Sound)
            && way == Way::Drawn
            && !listened
            && route.files.sound.is_some()
        {
            drawn = Some(found);
            way = match route.files.sound {
                Some(most) if most.kinds.contains(&VOICE) => Way::Voice,
                _ => Way::Heard,
            };
            continue;
        }
        break found;
    };
    let mut whole_of_it = false;
    if way == Way::Itself
        && let Some(essence) = essence
    {
        let fits = Fits::of(way, route, request.closely, essence, often);
        let (whole, rest) = as_itself(essence, source, request, fits, &found, words.as_deref())?;
        lost.extend(rest);
        shown.push(match (whole.part.pages, whole.millis) {
            (_, Some(millis)) => {
                let from = whole.part.from.unwrap_or(0);
                What::Sound {
                    from,
                    until: whole.part.until.unwrap_or(from + millis),
                }
            }
            (Some((first, last)), None) => What::Pdf { first, last },
            (None, None) => What::Pdf {
                first: 1,
                last: found.pages.unwrap_or(TO_THE_LAST),
            },
        });
        whole_of_it = matches!(found.kind, Kind::Sound | Kind::Video);
        let bytes = match source.content.whole(oath_core::look::MAX_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(why) => return Ok(Err(Some(why.to_string()))),
        };
        kept.give(whole, &bytes, request.closely)?;
    }
    // What is said in it, for a model that is given none of it to hear.
    let mut heard = known.as_ref().and_then(|known| known.heard);
    let hears = way == Way::Itself
        || shown
            .iter()
            .any(|one| matches!(one, What::Sound { .. } | What::Clip { .. }));
    if matches!(found.kind, Kind::Sound | Kind::Video) && !hears {
        let from = in_millis(request.from_seconds).unwrap_or(0);
        let end = found.millis.unwrap_or(u64::MAX);
        let asked = in_millis(request.to_seconds).unwrap_or(from.saturating_add(WRITTEN_AT_ONCE));
        let until = asked.min(end);
        if heard != Some((from, until)) {
            heard = None;
            words = None;
        }
        match files.hears() {
            Some(transcriber) if heard.is_none() && from < until => {
                let written = written_down(
                    reading,
                    transcriber,
                    asker,
                    source,
                    route,
                    (from, until),
                    kept,
                )
                .await;
                transcriber.done(&asker.origin);
                lost.extend(written.lost);
                if !written.lines.is_empty() {
                    words = Some(Arc::from(written.lines.join("\n")));
                }
                if written.to == until {
                    heard = Some((from, until));
                }
                if until < end && request.to_seconds.is_none() {
                    lost.push(after(until));
                }
            }
            Some(_) => {}
            None => lost.push(
                "what is said in it: this model hears no sound, and a deployment named for \
                 TRANSCRIPTION in models.toml would write it down"
                    .to_owned(),
            ),
        }
    }
    files.remember(
        source.content_hash.clone(),
        Known {
            found: Found {
                given: Vec::new(),
                lost: Vec::new(),
                ..found.clone()
            },
            words: words.clone(),
            heard,
        },
    );
    if found.kind == Kind::Picture && !route.takes_images && words.is_none() {
        return Ok(Err(None));
    }
    let words = match words {
        Some(words) => {
            let id = kept.put(words.as_bytes(), "text/plain; charset=utf-8")?;
            Some((id, words))
        }
        None => None,
    };
    let found = Found { lost, ..found };
    let given = Shows {
        numbers: &shown,
        begins_at,
        whole_of_it,
    };
    Ok(Ok(said(
        request,
        route,
        &found,
        given,
        words.as_ref().map(|(id, words)| (*id, &**words)),
        cells.as_deref(),
    )))
}

/// What of a file a look shows.
#[derive(Debug, Clone, Copy)]
struct Shows<'s> {
    /// Which of its parts.
    numbers: &'s [What],
    /// When in a recording what was cut out of it begins, where any was.
    begins_at: Option<u64>,
    /// Whether a recording went to its model's provider whole, as it is.
    whole_of_it: bool,
}

/// What was written down of what is said in a recording.
struct Written {
    lines: Vec<String>,
    /// How far, in thousandths of a second.
    to: u64,
    lost: Vec<String>,
}

/// What is said in `source` from one time until another, written down by `transcriber`: as
/// much at a time as it takes, each part ending where it is quiet.
async fn written_down(
    reading: &Reading<'_>,
    transcriber: &crate::hearing::Transcriber,
    asker: Asker,
    source: &Source,
    route: ViewRoute,
    (from, until): (u64, u64),
    kept: &mut Kept<'_>,
) -> Written {
    use oath_inference::transcription::Sound;
    let most = transcriber.most();
    let once = most
        .millis
        .min(most.bytes / (2 * u64::from(SAMPLES)) * 1_000)
        .max(1_000);
    let mut written = Written {
        lines: Vec::new(),
        to: from,
        lost: Vec::new(),
    };
    while written.to < until {
        let next = until.min(written.to.saturating_add(once));
        let asked = Asked {
            name: source.name.clone(),
            password: None,
            unlocked: false,
            words: false,
            show: Some(Show {
                form: Form::Sound { rate: SAMPLES },
                from: Some(written.to),
                until: Some(next),
                ..Show::default()
            }),
            within: None,
        };
        // Each part of an hour is a look of its own, as to its time.
        let reading = Reading {
            begun: std::time::Instant::now(),
            ..reading.clone()
        };
        let sound = match reading.read(&source.content, asked).await {
            Err(stopped) => {
                written.lost.push(format!(
                    "what is said after {}: {stopped}",
                    clock(written.to)
                ));
                break;
            }
            Ok(Ok((Answer::Found(_), given))) => given.first().and_then(|wav| Sound::read(wav)),
            Ok(Ok((Answer::Refused(refused), _))) => {
                written
                    .lost
                    .push(format!("what is said in it: it {refused}"));
                break;
            }
            Ok(Err(error)) => {
                written.lost.push(format!("what is said in it: {error}"));
                break;
            }
        };
        let Some(sound) = sound.filter(|sound| sound.millis() > 0) else {
            break;
        };
        let sound = if next < until {
            sound.to_a_quiet_place()
        } else {
            sound
        };
        let length = sound.millis();
        let recording = crate::hearing::Recording {
            of: match source.artifact_id {
                Some(id) => format!("artifact:{id}"),
                None => format!("file:{}", source.name),
            },
            sensitivity: source.sensitivity,
            shown_by_yes: source.shown_by_yes,
            sound,
        };
        let spent = |all: &[oath_core::inference::Usage]| {
            all.iter().fold(0_u64, |all, one| {
                all.saturating_add(one.cost_micros.unwrap_or(0))
            })
        };
        let left = route
            .may_spend_micros
            .map(|most| most.saturating_sub(spent(kept.spent)));
        match transcriber
            .lines(
                asker.origin,
                recording,
                left,
                asker.requested_by,
                reading.stop.clone(),
                kept.spent,
            )
            .await
        {
            Ok(lines) => {
                let at = written.to;
                written
                    .lines
                    .extend(lines.into_iter().map(|line| line.later(at).to_string()));
                // The last of it may be shorter than it said it was.
                written.to = if next == until {
                    until
                } else {
                    at.saturating_add(length)
                };
            }
            Err(why) => {
                written.lost.push(if written.lines.is_empty() {
                    format!("what is said in it: {why}")
                } else {
                    format!("what is said after {}: {why}", clock(written.to))
                });
                break;
            }
        }
    }
    written
}

/// Whose look it is, for what other models are asked for it.
#[derive(Debug, Clone, Copy)]
struct Asker {
    origin: crate::memory::Origin,
    /// The event that requested the look.
    requested_by: Option<oath_core::ids::EventId>,
}

/// What is not shown of a recording after `until`.
fn after(until: u64) -> String {
    format!(
        "what is after {}: ask for it with `from_seconds`",
        clock(until)
    )
}

/// Whether `request` names an end, and `until` is that one.
fn ends_at(request: &ViewRequest, until: u64) -> bool {
    in_millis(request.to_seconds).is_some_and(|to| to <= until)
}

fn in_millis(seconds: Option<f64>) -> Option<u64> {
    seconds.map(|seconds| (seconds * 1_000.0) as u64)
}

/// What a file of the kind `essence` is, that this machine has nothing to read with.
fn unread(essence: &str, source: &Source) -> Found {
    let kind = match essence.split_once('/') {
        Some(("audio", _)) => Kind::Sound,
        Some(("video", _)) => Kind::Video,
        _ if essence.contains("powerpoint") || essence.contains("presentation") => Kind::Slides,
        _ => Kind::Writing,
    };
    let format = source
        .name
        .rsplit_once('.')
        .map_or("file", |(_, ending)| ending)
        .to_ascii_lowercase();
    Found {
        kind,
        format,
        pages: None,
        sheets: Vec::new(),
        millis: None,
        pixels: None,
        holds: Vec::new(),
        lost: Vec::new(),
        given: Vec::new(),
    }
}

/// `source` given as itself, what of it is meant, as much as `fits`, and what of it is left
/// for another look.
fn as_itself(
    essence: &str,
    source: &Source,
    request: &ViewRequest,
    fits: Fits,
    found: &Found,
    words: Option<&str>,
) -> Result<(Whole, Vec<String>), CapabilityError> {
    let mut lost = Vec::new();
    let mut whole = Whole {
        // What moving pictures are kept in may hold sound alone.
        essence: match (found.kind, essence.strip_prefix("video/")) {
            (Kind::Sound, Some(kept_in)) => format!("audio/{kept_in}"),
            _ => essence.to_owned(),
        },
        name: named(source, &found.format),
        pages: None,
        words: None,
        millis: None,
        part: Part::default(),
        begins: None,
        begins_at: None,
    };
    if matches!(found.kind, Kind::Sound | Kind::Video) {
        let from = in_millis(request.from_seconds).unwrap_or(0);
        let asked = in_millis(request.to_seconds);
        let most = asked.map_or(HEARD_AT_ONCE, |to| to.saturating_sub(from));
        let until = from.saturating_add(most.min(fits.millis));
        // Past its end is refused.
        let until = found.millis.map_or(until, |end| end.min(until));
        let whole_of_it = found.millis == Some(until);
        if !whole_of_it && !ends_at(request, until) {
            lost.push(after(until));
        }
        whole.millis = Some(until.saturating_sub(from));
        whole.part.from = (from > 0).then_some(from);
        // Where its end is not known, only one asked for is named.
        whole.part.until = (!whole_of_it).then_some(until);
        if found.kind == Kind::Video {
            whole.part.frames = request
                .frames_per_second
                .map(|often| ((often * 1_000.0) as u32).clamp(1, 24_000));
        }
        return Ok((whole, lost));
    }
    let of = found.pages;
    let asked = request
        .numbered()?
        .map(|(first, last)| (first, last.or(of).unwrap_or(first)))
        .map(|(first, last)| (first, of.map_or(last, |of| of.min(last))));
    let part = match (asked, of) {
        (Some((first, last)), _) => {
            if of.is_some_and(|of| first > of) {
                return Err(CapabilityError::InvalidArguments {
                    detail: format!("it has {} pages", of.unwrap_or(0)),
                });
            }
            Some((first, last.min(first.saturating_add(fits.pages - 1))))
        }
        (None, Some(of)) if of > PAGES_AT_ONCE.min(fits.pages) => {
            Some((1, PAGES_AT_ONCE.min(fits.pages)))
        }
        (None, _) => None,
    };
    let wanted = asked.map(|(_, last)| last).or(of);
    if let (Some((_, last)), Some(wanted)) = (part, wanted)
        && last < wanted
    {
        lost.push(format!(
            "{}s {} to {wanted}: ask for them with `pages`",
            found.kind.part(),
            last + 1
        ));
    }
    whole.part.pages = part;
    whole.pages = part.map(|(first, last)| last - first + 1).or(of);
    whole.words = words.map(|words| {
        between(
            found.kind,
            words,
            part.map(|(first, _)| first),
            part.map(|(_, last)| last),
        )
        .len() as u64
    });
    Ok((whole, lost))
}

/// The name `source` is given by, ending as a file of its `format` does.
fn named(source: &Source, format: &str) -> String {
    let name = source.name.rsplit('/').next().unwrap_or_default();
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    let stem = if stem.is_empty() { "file" } else { stem };
    format!("{stem}.{format}")
}

/// `bytes`, a picture a sandbox made, held to what any image shown is held to: itself, or
/// a copy where it is too large.
pub(crate) fn checked(media_type: &str, bytes: Vec<u8>) -> Option<(ImageFacts, Vec<u8>)> {
    match oath_core::image::inspect(media_type, &bytes) {
        Ok(facts) => Some((facts, bytes)),
        Err(_) => copy_of(media_type, &bytes).ok(),
    }
}

/// `bytes`, a picture of `media_type` past what one shown whole may be, as a copy.
fn copy_of(media_type: &str, bytes: &[u8]) -> Result<(ImageFacts, Vec<u8>), ()> {
    let facts = oath_core::image::inspect_source(media_type, bytes).map_err(|_| ())?;
    let copy = oath_inference::scale::copy(facts.media_type, bytes, None).map_err(|_| ())?;
    Ok((
        ImageFacts {
            media_type: copy.media_type,
            width: copy.width,
            height: copy.height,
        },
        copy.bytes.to_vec(),
    ))
}

/// What is asked of what reads `source`, to be shown the `way` it is: its words, unless they
/// were read, and what of it to show.
fn asked(
    source: &Source,
    request: &ViewRequest,
    route: ViewRoute,
    way: Way,
    (fits, often): (Fits, u32),
    known: Option<&Known>,
    was_read: bool,
) -> Result<Asked, CapabilityError> {
    let mut from = in_millis(request.from_seconds);
    let mut until = in_millis(request.to_seconds);
    let pages = request
        .numbered()?
        .map(|(first, last)| (first, last.unwrap_or(TO_THE_LAST)));
    // As many as were asked for by number; and of a recording, as often.
    let most = match (pages, request.frames_per_second) {
        (_, Some(often)) => {
            let span = until
                .or_else(|| known.and_then(|known| known.found.millis))
                .unwrap_or(10_000)
                .saturating_sub(from.unwrap_or(0));
            ((span as f64 / 1_000.0 * often).ceil() as u32).clamp(1, 2 * PAGES_AT_ONCE)
        }
        (Some((first, last)), None) => last.saturating_sub(first).min(5 * PAGES_AT_ONCE - 1) + 1,
        (None, None) => PAGES_AT_ONCE,
    };
    let most = most.min(fits.pages);
    let side = if request.closely || request.region.is_some() {
        CLOSE_SIDE
    } else {
        PAGE_SIDE
    };
    if way.is_sound() || way == Way::Clip {
        // From a whole second, which is how its model is told where it begins.
        let begins = from.unwrap_or(0) / 1_000 * 1_000;
        let asked = until.map_or(HEARD_AT_ONCE, |until| until.saturating_sub(begins));
        from = Some(begins);
        until = Some(begins.saturating_add(asked.min(fits.millis)));
    }
    let form = match way {
        Way::Itself => None,
        Way::Pdf => Some(Form::Pdf),
        Way::Heard => Some(Form::Sound { rate: SAMPLES }),
        Way::Voice => Some(Form::Voice),
        Way::Clip => Some(Form::Clip {
            side: if request.closely {
                CLOSE_CLIP_SIDE
            } else {
                CLIP_SIDE
            },
            frames: often,
            bytes: route.files.video.map_or(0, |most| most.bytes),
        }),
        Way::Drawn if route.takes_images => Some(Form::Pictures { side }),
        Way::Drawn => Some(Form::Words),
    };
    Ok(Asked {
        name: source.name.clone(),
        password: None,
        unlocked: false,
        words: !was_read,
        show: form.map(|form| Show {
            form,
            pages,
            sheet: request.sheet.clone(),
            cells: request.cells.clone(),
            from,
            until,
            region: request.region,
            most: Some(most),
            rows: Some(ROWS_AT_ONCE),
        }),
        within: None,
    })
}

/// What a look at `found` says: what it is, what of it is shown, and where its words are.
fn said(
    request: &ViewRequest,
    route: ViewRoute,
    found: &Found,
    shows: Shows<'_>,
    words: Option<(ArtifactId, &str)>,
    cells: Option<&str>,
) -> String {
    let numbers = shows.numbers;
    let mut out = format!("{}: {}", request.subject(), described(found));
    if !found.holds.is_empty() {
        out.push_str(&format!(" It also holds {}.", found.holds.join("; ")));
    }
    if let Some((id, words)) = words {
        let part = found.kind.part();
        out.push_str(&format!(
            "\n{WORDS_ARE}{id}, {} lines",
            words.lines().count()
        ));
        if found.kind == Kind::Picture {
            out.push('.');
        } else if matches!(found.kind, Kind::Sound | Kind::Video) {
            out.push_str(
                ", each beginning with when it is said, as another model wrote it down: find a \
                 place in them with artifact.search and read on with artifact.read.",
            );
        } else {
            out.push_str(&format!(
                ", each {part} marked `{MARK} {part} … {MARK}`: find a place in them with \
                 artifact.search and read on with artifact.read."
            ));
        }
    }
    if !numbers.is_empty() {
        out.push_str(&format!(
            "\nShown with this result: {}.",
            listed(found.kind, numbers)
        ));
        out.push_str(if numbers.len() == 1 {
            STAYS
        } else {
            " They stay with it while the turn has room for them."
        });
        if let Some((_, words)) = words {
            let hiding = hiding(found.kind, numbers, words);
            if !hiding.is_empty() {
                out.push_str(&format!(
                    "\nIt holds words that no one who looks at it sees, on {} {}: its words' \
                     artifact says which.",
                    found.kind.part(),
                    hiding.join(", ")
                ));
            }
        }
    } else if !route.takes_images && !matches!(found.kind, Kind::Sheets | Kind::Sound) {
        out.push_str(
            "\nThis session's current model takes no image, so nothing of how it looks is shown.",
        );
    }
    let begins_at = shows.begins_at.filter(|at| *at > 0).map(clock);
    if let Some(at) = &begins_at {
        out.push_str(&format!("\n{BEGINS_AT}{at}{OF_THE_FILE}"));
    }
    if shows.whole_of_it {
        out.push_str(
            "\nThe whole of it was sent, with whatever it says of itself: nothing here cuts a \
             part out of one, which `ffmpeg` does.",
        );
    }
    if !found.lost.is_empty() {
        out.push_str(&format!("\nNot given: {}.", found.lost.join("; ")));
    }
    // A provider that finds the places itself is asked to, of what it was given to read.
    let finds = route.files.cites && numbers.iter().any(|one| matches!(one, What::Pdf { .. }));
    // Of what was cut out of a recording its model says when by that, and the host when in
    // the file ([`looked_at`]).
    if (words.is_some() || shows.begins_at.is_some()) && !finds {
        let called = match &begins_at {
            Some(at) => crate::citing::from(&request.called(), at),
            None => request.called(),
        };
        out.push_str(
            &crate::citing::asked(&called, found.kind, words.is_some()).unwrap_or_default(),
        );
    }
    // What is shown, as words too where there is room: what small print says is surer read
    // than seen.
    let room = MAX_FILE_OBSERVATION_BYTES.saturating_sub(out.len() + 200);
    if let Some(cells) = cells {
        out.push('\n');
        out.push_str(&fitted(cells, room));
    } else if let Some((_, words)) = words
        && !numbers.iter().any(|one| matches!(one, What::Pdf { .. }))
    {
        let part = shown_words(found.kind, request, numbers, words);
        if !part.is_empty() {
            out.push('\n');
            out.push_str(&fitted(part, room));
        }
    }
    out
}

/// Which pages, of those given as a document, hold words a person who looks at them does
/// not see: its provider reads those beside the rest, and says nothing of it.
fn hiding(kind: Kind, shown: &[What], words: &str) -> Vec<String> {
    shown
        .iter()
        .filter_map(|one| match one {
            What::Pdf { first, last } => Some(*first..=*last),
            _ => None,
        })
        .flatten()
        .take_while(|page| *page <= 10_000)
        .filter(|page| between(kind, words, Some(*page), Some(*page)).contains(UNSEEN))
        .map(|page| page.to_string())
        .collect()
}

/// `words` within `room`, in whole lines, saying where it stops.
fn fitted(words: &str, room: usize) -> String {
    if words.len() <= room {
        return words.trim_end().to_owned();
    }
    let mut out = String::new();
    for line in words.lines() {
        if out.len() + line.len() + 1 > room {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("(more of it is in its words' artifact)");
    out
}

/// What the parts looked at say, of `words`: the pages shown, or asked for; from the
/// first where none was named.
fn shown_words<'w>(kind: Kind, request: &ViewRequest, shown: &[What], words: &'w str) -> &'w str {
    let numbered: Vec<u32> = shown
        .iter()
        .filter_map(|one| match one {
            What::Page { number, .. } => Some(*number),
            _ => None,
        })
        .collect();
    let asked = request.numbered().ok().flatten();
    let first = numbered.first().copied().or(asked.map(|(first, _)| first));
    let last = numbered
        .last()
        .copied()
        .or_else(|| asked.and_then(|(_, last)| last));
    between(kind, words, first, last)
}

/// `words` from the mark of its part `first`, or its beginning, to that of the one after
/// `last`, or its end; nothing where `first` is not in it.
fn between(kind: Kind, words: &str, first: Option<u32>, last: Option<u32>) -> &str {
    let begins = |number: u32| {
        let mark = format!("{MARK} {} {number} {MARK}", kind.part());
        if words.starts_with(&mark) {
            Some(0)
        } else {
            words.find(&format!("\n{mark}")).map(|at| at + 1)
        }
    };
    let from = first.map_or(Some(0), begins);
    let to = last
        .and_then(|last| begins(last.saturating_add(1)))
        .unwrap_or(words.len());
    match from {
        Some(from) if from < to => &words[from..to],
        _ => "",
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// What a look that says `said` was at, where it was a file with words of its own, or a
/// recording: read from its first lines, which are the host's ([`said`]).
pub(crate) fn looked_at(said: &str) -> Option<crate::citing::Looked> {
    let first = said.lines().next()?;
    let (subject, kind) = first.match_indices(": ").find_map(|(at, _)| {
        let rest = &first[at + 2..];
        let kind = DESCRIBED
            .iter()
            .find(|(begins, _)| rest.starts_with(begins))?
            .1;
        Some((&first[..at], kind))
    })?;
    let words = said
        .lines()
        .take(3)
        .find_map(|line| line.strip_prefix(WORDS_ARE))
        .and_then(|rest| rest.split_once(','))
        .and_then(|(id, _)| id.parse().ok());
    if words.is_none() && !matches!(kind, Kind::Sound | Kind::Video) {
        return None;
    }
    let begins_at = said
        .lines()
        .take(6)
        .find_map(|line| line.strip_prefix(BEGINS_AT)?.strip_suffix(OF_THE_FILE))
        .and_then(oath_inference::transcription::at);
    let (name, path) = match subject.strip_prefix("artifact ") {
        Some(id) => (id.to_owned(), None),
        None => (file_name(subject).to_owned(), Some(subject.to_owned())),
    };
    Some(crate::citing::Looked::new(name, path, kind, words).cut_from(begins_at))
}

/// What is said of when in a recording what was cut out of it begins, and after that.
const BEGINS_AT: &str = "What is given of it was cut out of it: its own 0:00 is ";
const OF_THE_FILE: &str = " of the file.";

/// How what says where a file's words are begins.
const WORDS_ARE: &str = "Its words are artifact ";

/// How each kind of file's description begins ([`described`]).
const DESCRIBED: [(&str, Kind); 7] = [
    ("a PDF of ", Kind::Pdf),
    ("a document (", Kind::Writing),
    ("slides (", Kind::Slides),
    ("a spreadsheet (", Kind::Sheets),
    ("a picture (", Kind::Picture),
    ("a recording (", Kind::Sound),
    ("a video (", Kind::Video),
];

/// What a file is, in a few words.
pub(crate) fn described(found: &Found) -> String {
    let format = &found.format;
    let counted = |count: u32, one: &str| {
        if count == 1 {
            format!("1 {one}")
        } else {
            format!("{count} {one}s")
        }
    };
    match found.kind {
        Kind::Pdf => format!("a PDF of {}.", counted(found.pages.unwrap_or(0), "page")),
        Kind::Writing | Kind::Slides => {
            let what = if found.kind == Kind::Slides {
                "slides"
            } else {
                "a document"
            };
            let length = found
                .pages
                .map(|pages| format!(", {}", counted(pages, found.kind.part())))
                .unwrap_or_default();
            format!("{what} ({format}){length}.")
        }
        Kind::Sheets => {
            let sheets: Vec<String> = found
                .sheets
                .iter()
                .take(40)
                .map(|sheet| {
                    format!(
                        "\"{}\", {} by {}{}",
                        sheet.name,
                        counted(sheet.rows, "row"),
                        counted(sheet.columns, "column"),
                        if sheet.hidden { ", hidden" } else { "" }
                    )
                })
                .collect();
            format!(
                "a spreadsheet ({format}) of {}: {}.",
                counted(u32::try_from(found.sheets.len()).unwrap_or(0), "sheet"),
                sheets.join("; ")
            )
        }
        Kind::Picture => {
            let size = found
                .pixels
                .map(|size| format!(", {}x{} pixels", size.width, size.height))
                .unwrap_or_default();
            let frames = found
                .pages
                .map(|frames| format!(", {}", counted(frames, "frame")))
                .unwrap_or_default();
            format!("a picture ({format}){size}{frames}.")
        }
        Kind::Sound | Kind::Video => {
            let what = if found.kind == Kind::Sound {
                "a recording"
            } else {
                "a video"
            };
            let length = found
                .millis
                .map(|millis| format!(", {}", clock(millis)))
                .unwrap_or_default();
            format!("{what} ({format}){length}.")
        }
    }
}

/// `millis` as a person reads a clock.
pub(crate) fn clock(millis: u64) -> String {
    let seconds = millis / 1_000;
    if seconds >= 3_600 {
        format!(
            "{}:{:02}:{:02}",
            seconds / 3_600,
            seconds / 60 % 60,
            seconds % 60
        )
    } else {
        format!("{}:{:02}", seconds / 60, seconds % 60)
    }
}

/// Which parts are shown, by the numbers of the whole.
fn listed(kind: Kind, numbers: &[What]) -> String {
    let pictures = numbers
        .iter()
        .filter_map(|one| match one {
            What::Picture { number } => Some(number.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    if !pictures.is_empty() {
        return format!(
            "picture{} {} of those its words name",
            if pictures.len() == 1 { "" } else { "s" },
            pictures.join(", ")
        );
    }
    let mut whole = Vec::new();
    for one in numbers {
        match one {
            What::Pdf { first, last } if *last == TO_THE_LAST && *first == 1 => {
                whole.push("all of it, as itself".to_owned());
            }
            What::Pdf { first, last } if first == last => {
                whole.push(format!("{} {first}, as a document", kind.part()));
            }
            What::Pdf { first, last } => {
                whole.push(format!("{}s {first} to {last}, as a document", kind.part()));
            }
            What::Clip { from, until } => whole.push(format!(
                "its part from {} to {}, made small",
                clock(*from),
                clock(*until)
            )),
            What::Sound { from, until } => {
                let what = if kind == Kind::Video && numbers.len() == 1 {
                    "it"
                } else {
                    "its sound"
                };
                whole.push(format!("{what}, {} to {}", clock(*from), clock(*until)));
            }
            _ => {}
        }
    }
    let pages: Vec<(u32, Option<u64>)> = numbers
        .iter()
        .filter_map(|one| match one {
            What::Page { number, at } => Some((*number, *at)),
            _ => None,
        })
        .collect();
    let part = kind.part();
    let drawn = if pages.iter().any(|(_, at)| at.is_some()) {
        let when: Vec<String> = pages.iter().filter_map(|(_, at)| at.map(clock)).collect();
        Some(format!("the frames at {}, in order", when.join(", ")))
    } else {
        match pages.as_slice() {
            [_] if kind == Kind::Picture => Some("it, drawn".to_owned()),
            [(only, _)] => Some(format!("{part} {only}")),
            [(first, _), .., (last, _)] => Some(format!("{part}s {first} to {last}, in order")),
            [] => None,
        }
    };
    drawn
        .into_iter()
        .chain(whole)
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_inference::files::{FilesTaken, Most};

    const WORD: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

    fn taking(kinds: &'static [&'static str]) -> Most {
        Most {
            kinds,
            bytes: 1_000,
            pages: 100,
            millis: 1_200_000,
            tokens: 100,
        }
    }

    /// A route whose model's provider reads each kind, and is told which part is meant.
    fn route() -> ViewRoute {
        ViewRoute {
            takes_images: true,
            image_side: None,
            files: FilesTaken {
                pdf: Some(taking(oath_inference::files::PDF)),
                office: Some(taking(&[WORD])),
                sound: Some(taking(&["audio/mpeg", "audio/mp4"])),
                video: Some(taking(&["video/mp4"])),
                heard_in_all: None,
                parts: true,
                cites: false,
            },
            page_tokens: (1_500, 5_000),
            ..ViewRoute::default()
        }
    }

    fn source(bytes: usize) -> Source {
        Source {
            content: vec![0; bytes].into(),
            content_hash: "blake3:0".to_owned(),
            media_type: None,
            name: "talks/Costs 2026.docx".to_owned(),
            artifact_id: Some(ArtifactId::generate()),
            sensitivity: Sensitivity::Normal,
            shown_by_yes: false,
        }
    }

    fn asking(request: serde_json::Value) -> ViewRequest {
        serde_json::from_value(request).unwrap()
    }

    // Each kind of file goes the best way its model's provider has for it: as itself, as
    // the pages of it, as what is heard in it, or as pictures; and as pictures where it is
    // past what one call carries, or a part of a page is asked for.
    #[test]
    fn each_file_is_shown_the_best_way_its_models_provider_has() {
        let plain = asking(serde_json::json!({}));
        let closely = asking(serde_json::json!({ "closely": true }));
        let part = asking(serde_json::json!({ "region": [0, 0, 500, 500] }));
        let all = route();
        let mut cutting = route();
        cutting.files.parts = false;
        cutting.files.office = None;
        cutting.files.video = None;
        let seeing = ViewRoute {
            files: FilesTaken::default(),
            ..route()
        };
        for (essence, size, request, ways) in [
            (
                "application/pdf",
                10,
                &plain,
                [Way::Pdf, Way::Pdf, Way::Drawn],
            ),
            // Cut to its pages, it may be small enough.
            (
                "application/pdf",
                5_000,
                &plain,
                [Way::Pdf, Way::Pdf, Way::Drawn],
            ),
            (
                "application/pdf",
                10,
                &closely,
                [Way::Drawn, Way::Drawn, Way::Drawn],
            ),
            (
                "application/pdf",
                10,
                &part,
                [Way::Drawn, Way::Drawn, Way::Drawn],
            ),
            (WORD, 10, &plain, [Way::Itself, Way::Pdf, Way::Drawn]),
            (WORD, 5_000, &plain, [Way::Pdf, Way::Pdf, Way::Drawn]),
            // Whatever its size: the part that is meant goes, made small.
            (
                "audio/mpeg",
                10,
                &plain,
                [Way::Voice, Way::Voice, Way::Drawn],
            ),
            (
                "audio/flac",
                5_000,
                &plain,
                [Way::Voice, Way::Voice, Way::Drawn],
            ),
            (
                "video/mp4",
                5_000,
                &plain,
                [Way::Clip, Way::Drawn, Way::Drawn],
            ),
            ("video/mp4", 10, &part, [Way::Drawn, Way::Drawn, Way::Drawn]),
            ("application/vnd.ms-excel", 10, &plain, [Way::Drawn; 3]),
            ("image/tiff", 10, &plain, [Way::Drawn; 3]),
        ] {
            for (route, expected) in [all, cutting, seeing].into_iter().zip(ways) {
                assert_eq!(
                    way(Some(essence), &source(size), request, route),
                    expected,
                    "{essence} of {size}"
                );
            }
        }
        // Where nothing cuts one: whole, where a call carries it and says which part is meant,
        // and else as what is heard in it or as pictures.
        for (essence, size, ways) in [
            ("audio/mpeg", 10, [Way::Itself, Way::Heard, Way::Drawn]),
            ("audio/mpeg", 5_000, [Way::Heard, Way::Heard, Way::Drawn]),
            ("audio/flac", 10, [Way::Heard, Way::Heard, Way::Drawn]),
            ("video/mp4", 10, [Way::Itself, Way::Drawn, Way::Drawn]),
            ("video/mp4", 5_000, [Way::Drawn; 3]),
        ] {
            for (route, expected) in [all, cutting, seeing].into_iter().zip(ways) {
                let uncut = uncut(essence, &source(size), route);
                assert_eq!(uncut, expected, "{essence} of {size}");
            }
        }
    }

    // What one look shows is held to its model's room, whichever way it goes, and always
    // something.
    #[test]
    fn a_look_is_held_to_what_its_model_has_room_for() {
        let mut held = route();
        held.room = Some(11_000);
        let fits = move |way, closely, essence| Fits::of(way, held, closely, essence, FRAMES);
        assert_eq!(fits(Way::Drawn, false, "").pages, 7);
        assert_eq!(fits(Way::Drawn, true, "").pages, 2);
        assert_eq!(fits(Way::Pdf, false, "application/pdf").pages, 10);
        assert_eq!(fits(Way::Itself, false, "video/mp4").millis, 110_000);
        // A thousand bytes hold no second of sound, and what is asked for is refused then.
        assert_eq!(fits(Way::Heard, false, "audio/mpeg").millis, 0);
        // What is made small is held to its size as it goes: some seven times as long.
        held.files.sound = Some(Most {
            bytes: 320_000,
            ..taking(&[VOICE])
        });
        let sound = |way| Fits::of(way, held, false, "audio/mpeg", FRAMES).millis;
        assert_eq!((sound(Way::Heard), sound(Way::Voice)), (10_000, 72_000));
        // And twice the frames take twice the room.
        let clip = |frames| Fits::of(Way::Clip, held, false, "video/mp4", frames).millis;
        assert_eq!((clip(500), clip(2_000)), (110_000, 55_000));
        held.room = Some(1);
        assert_eq!(Fits::of(Way::Drawn, held, true, "", FRAMES).pages, 1);
        held.room = None;
        assert_eq!(Fits::of(Way::Pdf, held, false, "", FRAMES).pages, 100);
        assert_eq!(
            Fits::of(Way::Itself, held, false, "audio/mp4", FRAMES).millis,
            1_200_000
        );
    }

    fn found(kind: Kind, format: &str, pages: Option<u32>, millis: Option<u64>) -> Found {
        Found {
            pages,
            millis,
            ..unread(
                match kind {
                    Kind::Sound => "audio/x",
                    Kind::Video => "video/x",
                    _ => WORD,
                },
                &Source {
                    name: format!("x.{format}"),
                    ..source(1)
                },
            )
        }
    }

    // A file given as itself says which part is meant, never past its end, and what is
    // left for another look.
    #[test]
    fn a_file_given_as_itself_says_which_part_is_meant_and_what_is_left() {
        let fits = Fits {
            pages: 30,
            millis: 900_000,
        };
        let given = |essence: &str, request, found: &Found| {
            as_itself(essence, &source(1), &asking(request), fits, found, None).unwrap()
        };
        let long = found(Kind::Writing, "docx", Some(50), None);
        for (request, pages, left) in [
            (serde_json::json!({}), Some((1, 20)), "pages 21 to 50"),
            (serde_json::json!({ "pages": "4" }), Some((4, 4)), ""),
            (serde_json::json!({ "pages": "45-" }), Some((45, 50)), ""),
            (serde_json::json!({ "pages": "45-90" }), Some((45, 50)), ""),
            (
                serde_json::json!({ "pages": "2-50" }),
                Some((2, 31)),
                "pages 32 to 50",
            ),
        ] {
            let (whole, lost) = given(WORD, request, &long);
            assert_eq!(whole.part.pages, pages);
            assert_eq!(whole.pages, pages.map(|(first, last)| last - first + 1));
            assert_eq!(whole.name, "Costs 2026.docx");
            assert!(lost.join("").starts_with(left), "{lost:?}");
            assert_eq!(lost.is_empty(), left.is_empty(), "{lost:?}");
        }
        let past = asking(serde_json::json!({ "pages": "51" }));
        assert!(as_itself(WORD, &source(1), &past, fits, &long, None).is_err());
        let (whole, lost) = given(
            WORD,
            serde_json::json!({}),
            &found(Kind::Writing, "docx", Some(3), None),
        );
        assert!(whole.part.is_all() && lost.is_empty());

        let film = found(Kind::Video, "mp4", None, Some(3_600_000));
        let (whole, lost) = given(
            "video/mp4",
            serde_json::json!({ "from_seconds": 60, "frames_per_second": 2 }),
            &film,
        );
        assert_eq!(
            (whole.part.from, whole.part.until, whole.part.frames),
            (Some(60_000), Some(660_000), Some(2_000))
        );
        assert_eq!(whole.millis, Some(600_000));
        assert_eq!(
            lost,
            ["what is after 11:00: ask for it with `from_seconds`"]
        );
        // As far as fits, of what was asked; and to its end, no further.
        let (whole, lost) = given(
            "video/mp4",
            serde_json::json!({ "to_seconds": 3_000 }),
            &film,
        );
        assert_eq!((whole.part.until, lost.len()), (Some(900_000), 1));
        let (whole, lost) = given(
            "video/mp4",
            serde_json::json!({ "from_seconds": 3_500, "to_seconds": 9_000 }),
            &film,
        );
        assert_eq!((whole.part.until, lost.len()), (None, 0));
        assert_eq!(whole.millis, Some(100_000));
        // What holds moving pictures may hold sound alone, and is given as what it is.
        let (whole, _) = given(
            "video/mp4",
            serde_json::json!({}),
            &found(Kind::Sound, "m4a", None, Some(5_000)),
        );
        assert_eq!(whole.essence, "audio/mp4");
    }
}
