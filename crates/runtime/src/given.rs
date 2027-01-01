//! A file a person gives with a message.
//!
//! It is read as the person, from wherever they can read, and not as an agent: the act is
//! theirs. What it is is found out as it is given, so the person is told at once: that it
//! has a password, which is asked of them and kept nowhere; that its name or its words look
//! like they hold a secret, which they may give all the same; or that nothing here reads it.
//!
//! What is given is kept as an artifact of the session, without its password where it had
//! one, and named by the message it comes with. The turn that message starts looks at it
//! first, as its agent would look at any artifact: what a model is shown of a file, and how
//! it says where in it a thing stands, is the same whoever chose it.

use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use oath_core::event::GivenFile;
use oath_core::ids::{ArtifactId, SessionId};
use oath_core::look::{Answer, Asked, MAX_RECORDING_BYTES, Refused, What, sniffed};
use oath_execution::secret_paths::SecretRules;
use oath_execution::to_read::ToRead;
use oath_store::artifact::{ArtifactStore, PutRequest};

use crate::error::{RuntimeError, RuntimeResult};

/// How a message names a file given before it: this, and its artifact.
pub const GIVEN: &str = "oath:";

/// The most files one session holds given and not yet sent.
const HELD: usize = 64;

/// A file a person gives.
#[derive(Clone, PartialEq, Eq)]
pub struct Giving {
    /// Where it is, an absolute path.
    pub path: PathBuf,
    /// What it is called, where that is not its file's name: a picture from a clipboard.
    pub name: Option<String>,
    /// The password it opens with.
    pub password: Option<String>,
    /// Whether the person gives it though it looks like it holds a secret.
    pub anyway: bool,
}

/// Written by hand: a password is in no log.
impl std::fmt::Debug for Giving {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Giving")
            .field("path", &self.path)
            .field("name", &self.name)
            .field("locked", &self.password.is_some())
            .field("anyway", &self.anyway)
            .finish()
    }
}

/// A file the host looks at for an agent before its model's first word: one its person gave,
/// or one it was handed with its task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ToLook {
    pub(crate) at: At,
    /// What it is called, which the look and a mark that cites it say.
    pub(crate) name: String,
    pub(crate) media_type: String,
}

/// Where such a file is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum At {
    /// An artifact of the session.
    Artifact(ArtifactId),
    /// A path of the workspace the agent works in.
    Path(String),
}

impl ToLook {
    /// Whether a file of `media_type` is looked at, rather than read as text.
    pub(crate) fn is_one(media_type: &str) -> bool {
        media_type.starts_with("image/")
            || oath_core::look::Whole::modality_of(media_type).is_some()
    }

    /// The arguments of the host's look at it, which says what it is called: a model's never
    /// does.
    pub(crate) fn arguments(&self) -> String {
        let (what, which) = match &self.at {
            At::Artifact(id) => ("artifact_id", id.to_string()),
            At::Path(path) => ("path", path.clone()),
        };
        serde_json::json!({ what: which, "called": self.name }).to_string()
    }

    /// Which file a look of `arguments` was at, where it was the host's.
    pub(crate) fn looked_at(arguments: &str) -> Option<At> {
        let said: serde_json::Value = serde_json::from_str(arguments).ok()?;
        said.get("called")?;
        match (said["artifact_id"].as_str(), said["path"].as_str()) {
            (Some(id), _) => id.parse().ok().map(At::Artifact),
            (None, Some(path)) => Some(At::Path(path.to_owned())),
            (None, None) => None,
        }
    }
}

impl From<GivenFile> for ToLook {
    fn from(file: GivenFile) -> Self {
        Self {
            at: At::Artifact(file.artifact_id),
            name: file.name,
            media_type: file.media_type,
        }
    }
}

/// What a model must take to make anything of a file of `media_type`, where words cannot
/// stand for it: a picture has to be seen, a video too, and a recording heard, unless what
/// is said in one is `written_down`. A document's words are given to a model that sees none
/// of its pages.
pub(crate) fn needs(
    media_type: &str,
    written_down: bool,
) -> Option<oath_core::inference::Modality> {
    use oath_core::inference::Modality;
    if media_type.starts_with("image/") || media_type.starts_with("video/") {
        Some(Modality::Image)
    } else if media_type.starts_with("audio/") && !written_down {
        Some(Modality::Audio)
    } else {
        None
    }
}

/// The files a child's `spec` hands it that are looked at rather than read: each artifact by
/// the name the person gave it with, where they did, and each path that ends as one does.
pub(crate) fn handed(
    db: &std::sync::Arc<oath_store::Database>,
    session: SessionId,
    spec: &oath_core::task::ContextSpec,
) -> Vec<ToLook> {
    use oath_store::artifact::ArtifactCatalog as _;
    let paths = spec.files.iter().filter_map(|path| {
        Some(ToLook {
            at: At::Path(path.clone()),
            name: path.clone(),
            media_type: oath_core::look::by_ending(path)?.to_owned(),
        })
    });
    if spec.artifacts.is_empty() {
        return paths.collect();
    }
    let catalog = oath_store::artifact::SqliteArtifactCatalog::new(std::sync::Arc::clone(db));
    let names = names(db, session).unwrap_or_else(|error| {
        tracing::warn!(%error, "what the session's files are called could not be read");
        HashMap::new()
    });
    let artifacts = spec.artifacts.iter().filter_map(|id| {
        let record = match catalog.get(*id) {
            Ok(record) => record?,
            Err(error) => {
                tracing::warn!(%error, %id, "an artifact handed to a child could not be read");
                return None;
            }
        };
        ToLook::is_one(&record.mime_type).then(|| ToLook {
            at: At::Artifact(*id),
            name: names.get(id).cloned().unwrap_or_else(|| id.to_string()),
            media_type: record.mime_type,
        })
    });
    artifacts.chain(paths).collect()
}

/// What each file the session's person gave is called.
fn names(
    db: &std::sync::Arc<oath_store::Database>,
    session: SessionId,
) -> RuntimeResult<HashMap<ArtifactId, String>> {
    use oath_core::event::DomainEvent;
    use oath_store::EventStore as _;
    let events = oath_store::SqliteEventStore::new(
        std::sync::Arc::clone(db),
        std::sync::Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    let mut names = HashMap::new();
    for event_type in [
        "session.user_message.received",
        "turn.message.received",
        "session.question.answered",
    ] {
        let query = oath_store::EventQuery {
            event_type: oath_core::event::EventType::new(event_type).ok(),
            ..oath_store::EventQuery::for_session(session)
        };
        for event in events.read(&query)? {
            let files = match event.payload {
                DomainEvent::UserMessageReceived(message) => message.files,
                DomainEvent::TurnMessageReceived(said) => said.message.files,
                DomainEvent::PersonQuestionAnswered(answer) => answer.files,
                _ => continue,
            };
            names.extend(files.into_iter().map(|file| (file.artifact_id, file.name)));
        }
    }
    Ok(names)
}

/// What became of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Given {
    /// It is held for the person's next message.
    Held {
        /// The file.
        file: GivenFile,
        /// What it is, in a few words: `a PDF of 4 pages`.
        described: String,
        /// Its size, in bytes.
        bytes: u64,
        /// The digest of what it holds.
        digest: String,
    },
    /// It may be given to a session once there is one.
    Seen {
        /// What it is called.
        name: String,
        /// What it is, in a few words.
        described: String,
        /// Its size, in bytes.
        bytes: u64,
    },
    /// It has a password, and none was given, or another.
    Locked,
    /// It looks like it holds a secret, for the reason given: it is given only by one who says
    /// so.
    Secret(String),
}

/// The files given to each session, until a message takes them.
#[derive(Debug, Default)]
pub(crate) struct Held {
    by_session: Mutex<HashMap<SessionId, Vec<HeldFile>>>,
}

/// A file given, until a message takes it.
#[derive(Debug)]
struct HeldFile {
    file: GivenFile,
    /// What it was called as it was given, and the digest of what it holds.
    was: (String, String),
}

impl Held {
    /// Hold `file`, whose content is `digest`, for `session`'s next message, called as nothing
    /// else held is: an answer says by its name where it took something from. The same given
    /// again, its message refused, is the one held.
    pub(crate) fn hold(&self, session: SessionId, mut file: GivenFile, digest: &str) -> GivenFile {
        let mut all = self
            .by_session
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let held = all.entry(session).or_default();
        let was = (file.name.clone(), digest.to_owned());
        if let Some(same) = held.iter().find(|held| held.was == was) {
            return same.file.clone();
        }
        if held.len() == HELD {
            held.remove(0);
        }
        let (stem, ending) = match file.name.rsplit_once('.') {
            Some((stem, ending)) => (stem.to_owned(), format!(".{ending}")),
            None => (file.name.clone(), String::new()),
        };
        let mut number = 2;
        while held.iter().any(|other| other.file.name == file.name) {
            file.name = format!("{stem} {number}{ending}");
            number += 1;
        }
        held.push(HeldFile {
            file: file.clone(),
            was,
        });
        file
    }

    /// The file `artifact`, given to `session`.
    pub(crate) fn of(&self, session: SessionId, artifact: ArtifactId) -> Option<GivenFile> {
        self.by_session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&session)?
            .iter()
            .find(|held| held.file.artifact_id == artifact)
            .map(|held| held.file.clone())
    }

    /// Those of `session` a message took are held no more.
    pub(crate) fn taken(&self, session: SessionId, files: &[GivenFile]) {
        let mut all = self
            .by_session
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = all.get_mut(&session) {
            held.retain(|held| !files.contains(&held.file));
            if held.is_empty() {
                all.remove(&session);
            }
        }
    }
}

/// Open without waiting: `O_NONBLOCK`, as Linux writes it on every machine this runs on.
const NONBLOCK: i32 = 0o4000;

/// The file at `path`, called `name`, as whoever runs this host reads it: a regular file,
/// within what is read of one of its kind.
fn read(path: &Path, name: &str) -> Result<ToRead, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    if !path.is_absolute() {
        return Err("is not named by an absolute path".to_owned());
    }
    // A pipe or a device waits for no one.
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(NONBLOCK)
        .open(path)
        .map_err(|error| format!("could not be read: {error}"))?;
    let about = file
        .metadata()
        .map_err(|error| format!("could not be read: {error}"))?;
    if !about.is_file() {
        return Err("is not a file".to_owned());
    }
    ToRead::of(file, name).map_err(|error| error.to_string())
}

/// What a file was found to be.
struct Opened {
    /// Whether it had a password, and is without one here.
    was_locked: bool,
    /// It, without its password where it had one.
    content: ToRead,
    media_type: String,
    described: String,
    /// Its words, where any were read.
    words: Option<String>,
}

/// `content`, a file called `name`, opened with `password` where it has one.
async fn open(
    files: Option<&crate::files::Files>,
    content: ToRead,
    name: &str,
    password: Option<String>,
) -> Result<Result<Opened, Given>, String> {
    let essence = sniffed(content.head(), name).map(|(_, essence)| essence);
    if essence.is_none()
        && let ToRead::Bytes(bytes) = &content
        && !bytes.contains(&0)
        && !bytes.starts_with(b"{\\rtf")
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        let text = text.to_owned();
        return Ok(Ok(Opened {
            was_locked: false,
            media_type: "text/plain; charset=utf-8".to_owned(),
            described: match text.lines().count() {
                1 => "text, 1 line".to_owned(),
                lines => format!("text, {lines} lines"),
            },
            words: Some(text),
            content,
        }));
    }
    if let Some(media_type) = oath_core::image::sniff(content.head())
        && let ToRead::Bytes(bytes) = &content
        && let Ok(facts) = oath_core::image::inspect_source(media_type, bytes)
    {
        return Ok(Ok(Opened {
            was_locked: false,
            described: format!("a picture, {}x{} pixels", facts.width, facts.height),
            media_type: media_type.to_owned(),
            words: None,
            content,
        }));
    }
    let files = files.ok_or("is of no kind this host can show")?;
    let asked = Asked {
        name: name.to_owned(),
        // Nothing heard or seen has one.
        unlocked: password.is_some() && matches!(content, ToRead::Bytes(_)),
        password,
        words: true,
        show: None,
        within: None,
    };
    let (found, given) = match files.reader().read(content.clone(), &asked).await {
        Ok((Answer::Found(found), given)) => (found, given),
        Ok((Answer::Refused(Refused::Password), _)) => return Ok(Err(Given::Locked)),
        Ok((Answer::Refused(refused), _)) => return Err(refused.to_string()),
        Err(error) => return Err(format!("could not be read: {error}")),
    };
    let (mut words, mut opened) = (None, None);
    for (one, bytes) in found.given.iter().zip(given) {
        match one.what {
            What::Words => words = Some(String::from_utf8_lossy(&bytes).into_owned()),
            What::Unlocked => opened = Some(bytes),
            _ => {}
        }
    }
    let described = crate::files::described(&found);
    Ok(Ok(Opened {
        was_locked: opened.is_some(),
        content: opened.map_or(content, ToRead::from),
        media_type: essence.unwrap_or("application/octet-stream").to_owned(),
        described: described.trim_end_matches('.').to_owned(),
        words,
    }))
}

/// Whether the file at `path` looks like it holds a secret by its name, in the folder at
/// `root` by that folder's `rules`, and elsewhere by the built-in ones: which rule says so.
fn secret_by_name(
    path: &std::path::Path,
    root: Option<(&std::path::Path, &SecretRules)>,
) -> Option<String> {
    let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    if let Some((root, rules)) = root
        && let Ok(relative) = real.strip_prefix(root)
    {
        return rules.secret(relative.to_str()?);
    }
    let from_the_top = real.to_str()?.trim_start_matches('/');
    let home = std::env::home_dir().and_then(|home| {
        let home = std::fs::canonicalize(home).ok()?;
        Some(real.strip_prefix(home).ok()?.to_str()?.to_owned())
    });
    SecretRules::built_in().secret(home.as_deref().unwrap_or(from_the_top))
}

/// A file looked at, to be held.
pub(crate) struct Seen {
    opened: Opened,
    name: String,
    path: Option<String>,
}

impl Seen {
    /// What is said of one there is no session to hold for.
    pub(crate) fn unheld(self) -> Given {
        Given::Seen {
            name: self.name,
            described: self.opened.described,
            bytes: self.opened.content.size(),
        }
    }
}

/// Where what is given is kept, and how much room there has to be beside it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Keeps<'k> {
    pub(crate) artifacts: &'k std::sync::Arc<dyn ArtifactStore>,
    pub(crate) floor: &'k crate::disk::DiskFloor,
    /// The store's database, beside which artifacts are.
    pub(crate) database: &'k Path,
}

impl Keeps<'_> {
    /// Keep `content`, of `media_type`: a recording from its handle, a piece at a time, where
    /// there is room for it.
    async fn keep(
        self,
        content: &ToRead,
        media_type: &str,
    ) -> RuntimeResult<Result<oath_core::artifact::Artifact, String>> {
        let request = PutRequest::new(oath_core::artifact::ArtifactKind::Blob, media_type);
        let held = match content {
            ToRead::Bytes(bytes) => return Ok(Ok(self.artifacts.put(bytes, request)?)),
            ToRead::Open(held) => held.clone(),
        };
        if let Err(why) = self.floor.check_beside(self.database, held.size()) {
            return Ok(Err(format!("cannot be kept: {why}")));
        }
        let (artifacts, from) = (std::sync::Arc::clone(self.artifacts), held.clone());
        let stored = tokio::task::spawn_blocking(move || {
            artifacts.put_from(&mut from.reader().take(MAX_RECORDING_BYTES), request)
        })
        .await
        .map_err(|error| RuntimeError::Refused(error.to_string()))??;
        // Half of one and half of another is neither.
        if held.was_written_to() {
            if let Err(error) = self.artifacts.delete(stored.id) {
                tracing::warn!(%error, "a file written to as it was given is kept until the next start");
            }
            return Ok(Err(
                "was written to while it was read: give it once it is whole".to_owned(),
            ));
        }
        Ok(Ok(stored))
    }
}

/// Take `giving`, keeping it in `keeps`: what became of it. A file of the folder at
/// `root` is judged by that folder's secret `rules`.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`], naming the file, for one that cannot be read or shown.
pub(crate) async fn take(
    files: Option<&crate::files::Files>,
    keeps: Keeps<'_>,
    root: Option<(&std::path::Path, &SecretRules)>,
    giving: Giving,
) -> RuntimeResult<Given> {
    let Seen { opened, name, path } = match look(files, root, giving).await? {
        Ok(seen) => seen,
        Err(needs) => return Ok(needs),
    };
    let stored = keeps
        .keep(&opened.content, &opened.media_type)
        .await?
        .map_err(|why| {
            RuntimeError::Refused(format!("{} {why}", oath_core::text::reveal(&name)))
        })?;
    Ok(Given::Held {
        described: opened.described,
        bytes: stored.size,
        digest: stored.digest.to_string(),
        file: GivenFile {
            artifact_id: stored.id,
            name,
            media_type: opened.media_type,
            path,
            was_locked: opened.was_locked,
        },
    })
}

/// Look at `giving`: what it is, or what it needs before it may be given.
///
/// # Errors
///
/// As [`take`].
pub(crate) async fn look(
    files: Option<&crate::files::Files>,
    root: Option<(&std::path::Path, &SecretRules)>,
    giving: Giving,
) -> RuntimeResult<Result<Seen, Given>> {
    let named = giving.name.clone().or_else(|| {
        giving
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    let name = named.unwrap_or_else(|| "file".to_owned());
    // A mark that cites it is found by it.
    let name: String = name
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '[' | ']' | '"'))
        .take(200)
        .collect();
    let refused =
        |why: String| RuntimeError::Refused(format!("{} {why}", oath_core::text::reveal(&name)));
    // One written only to be given is judged by what it is called where it came from.
    let by_name = match &giving.name {
        Some(name) => SecretRules::built_in().secret(name),
        None => secret_by_name(&giving.path, root),
    };
    if !giving.anyway
        && let Some(rule) = by_name
    {
        return Ok(Err(Given::Secret(format!(
            "its name is one that keeps secrets ({rule})"
        ))));
    }
    let (path, called) = (giving.path.clone(), name.clone());
    let content = tokio::task::spawn_blocking(move || read(&path, &called))
        .await
        .map_err(|error| refused(error.to_string()))?
        .map_err(&refused)?;
    let opened = match open(files, content, &name, giving.password)
        .await
        .map_err(refused)?
    {
        Ok(opened) => opened,
        Err(given) => return Ok(Err(given)),
    };
    if !giving.anyway
        && let Some(words) = &opened.words
        && let Err(found) = oath_cognition::memory::secret::screen(words)
    {
        return Ok(Err(Given::Secret(format!("it holds {}", found.reason))));
    }
    Ok(Ok(Seen {
        opened,
        name,
        path: giving
            .name
            .is_none()
            .then(|| giving.path.to_string_lossy().into_owned()),
    }))
}

/// The fragments the text a person gave becomes, each read back from `read`; what is no
/// text is looked at instead. One that cannot be read is shown as a pointer to it.
pub(crate) fn fragments(
    files: &[GivenFile],
    read: &dyn Fn(&GivenFile) -> Option<String>,
) -> Vec<oath_cognition::FragmentSource> {
    use oath_core::context::{
        ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole,
    };
    files
        .iter()
        .filter(|file| file.media_type.starts_with("text/"))
        .map(|file| {
            let name = oath_core::text::reveal(&file.name);
            let pointer = format!(
                "The person gave {name} with their message, stored as {}; read it with \
                 artifact.read.",
                file.artifact_id
            );
            let fragment = |text: String| {
                oath_cognition::FragmentSource::full(
                    FragmentKind::EditorContext,
                    SemanticRole::EditorContext,
                    ContextAuthority::ExternalEvidence,
                    ContextPriority::WorkingSet,
                    format!("given:{}", file.artifact_id),
                    text,
                )
            };
            match read(file) {
                Some(text) => {
                    let full = format!(
                        "{name}, a file the person gave with their message, stored as {}.\n\n{text}",
                        file.artifact_id
                    );
                    if pointer.len() < full.len() {
                        fragment(full).with_rendering(Fidelity::Pointer, pointer)
                    } else {
                        fragment(full)
                    }
                }
                None => fragment(pointer),
            }
        })
        .collect()
}
