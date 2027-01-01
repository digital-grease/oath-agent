//! The files an editor's person gives with a prompt that are no text of the session's folder:
//! a picture, a recording, a file embedded whole, one linked from elsewhere.
//!
//! Each is handed to the host by where it is, since a frame to it is bounded far below what
//! a file may be: what the editor sent as bytes is written to a file of the person's own
//! first, gone once the host has read it. One that looks like it holds a secret is asked
//! about in the editor. One with a password has it asked for on a page of this computer's,
//! which the editor opens ([`crate::page`]); an editor that opens none is told where the file
//! can be given.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use oath_core::ids::SessionId;
use oath_protocol::client::Client;
use oath_protocol::command::{
    PromptAttachment, Request, Response, SessionGiveFileParams, SessionGiveFileResult,
};

use crate::page::{Page, Typed};
use crate::rpc::RpcError;

/// How long a file's password is waited for.
///
/// **Provisional**: time to find it, and not a day.
const PASSWORD_WAIT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// What the person is asked in their editor.
#[async_trait::async_trait]
pub(crate) trait Asks: Send + Sync {
    /// Whether they give a file `called` so though it may hold a secret, for `why`.
    async fn anyway(&self, called: &str, why: &str) -> bool;

    /// Whether the editor opens a page for them.
    fn opens_pages(&self) -> bool;

    /// Have the editor open `address`, saying `message`, as the question `id`: returns only
    /// where they decline it, or the prompt is cancelled.
    async fn declines_page(&self, id: &str, address: &str, message: &str);

    /// The page of the question `id` was answered.
    async fn page_over(&self, id: &str);
}

/// A file given with a prompt.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Gift {
    /// What it is called, where that is not its file's name.
    name: Option<String>,
    what: What,
}

#[derive(Debug, PartialEq, Eq)]
enum What {
    /// Where it is.
    At(PathBuf),
    /// What the editor sent of it.
    Bytes(Vec<u8>),
}

impl Gift {
    /// The file at `path`.
    pub(crate) const fn at(path: PathBuf) -> Self {
        Self {
            name: None,
            what: What::At(path),
        }
    }

    /// What an editor sent of a file, called as `uri` ends, or as its kind is.
    pub(crate) fn sent(uri: Option<&str>, media_type: Option<&str>, bytes: Vec<u8>) -> Self {
        let named = uri
            .map(|uri| uri.split(['?', '#']).next().unwrap_or(uri))
            .and_then(|uri| uri.rsplit('/').next())
            .map(|name| unescaped(name).unwrap_or_else(|| name.to_owned()))
            .filter(|name| !name.is_empty());
        let media_type = media_type.unwrap_or("application/octet-stream");
        let (kind, ending) = media_type.split_once('/').unwrap_or((media_type, "bin"));
        let ending = match ending.split(['+', ';']).next().unwrap_or("bin") {
            "jpeg" => "jpg",
            "x-wav" | "wave" | "vnd.wave" => "wav",
            "mpeg" => "mp3",
            other => other,
        };
        let what = match kind {
            "image" => "picture",
            "audio" => "recording",
            "video" => "video",
            _ => "file",
        };
        Self {
            name: Some(named.unwrap_or_else(|| format!("{what}.{ending}"))),
            what: What::Bytes(bytes),
        }
    }

    /// As [`Self::sent`], its bytes in base64.
    ///
    /// # Errors
    ///
    /// Where they are not.
    pub(crate) fn encoded(
        uri: Option<&str>,
        media_type: Option<&str>,
        data: &str,
    ) -> Result<Self, RpcError> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|_| RpcError::invalid_params("a file's data is not base64"))?;
        if bytes.is_empty() {
            return Err(RpcError::invalid_params("a file with nothing in it"));
        }
        Ok(Self::sent(uri, media_type, bytes))
    }

    /// What it is called.
    fn called(&self) -> String {
        let name = self.name.clone().or_else(|| match &self.what {
            What::At(path) => path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned()),
            What::Bytes(_) => None,
        });
        oath_core::text::reveal(&name.unwrap_or_else(|| "the file".to_owned())).into_owned()
    }
}

/// `text` with each `%XX` its byte.
pub(crate) fn unescaped(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let hex = std::str::from_utf8(bytes.get(at + 1..at + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The file `uri` links, where it is one of this computer's that is there and is not below
/// `folder`, whose files the agent reads itself.
pub(crate) fn from_elsewhere(uri: &str, folder: &Path) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path = rest.strip_prefix("localhost").unwrap_or(rest);
    let path = PathBuf::from(unescaped(path.split(['?', '#']).next()?)?);
    (path.is_absolute() && path.is_file() && !within(&path, folder)).then_some(path)
}

/// Whether `uri` is a file below `folder`, whether or not it is there: an editor may send one
/// not saved yet.
pub(crate) fn of_folder(uri: &str, folder: &Path) -> bool {
    uri.strip_prefix("file://")
        .map(|rest| rest.strip_prefix("localhost").unwrap_or(rest))
        .and_then(|path| unescaped(path.split(['?', '#']).next()?))
        .is_some_and(|path| within(Path::new(&path), folder))
}

/// Whether `path` is below `folder`, each as it resolves.
fn within(path: &Path, folder: &Path) -> bool {
    let resolved = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_owned());
    resolved(path).starts_with(resolved(folder))
}

/// A file written only to be given, gone with this.
struct Written(PathBuf);

impl Written {
    fn holding(bytes: &[u8]) -> std::io::Result<Self> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let folder =
            std::env::var_os("XDG_RUNTIME_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let path = folder.join(format!(
            "oath-editor-{}",
            oath_core::ids::ArtifactId::generate()
        ));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        let written = Self(path);
        file.write_all(bytes)?;
        Ok(written)
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Hand each of `gifts` to the host for `session_id`, asking the person by `asks` for what
/// one needs: what goes with their words.
///
/// # Errors
///
/// For the first that cannot be given, or that they would not give.
pub(crate) async fn give(
    client: &Client,
    session_id: SessionId,
    gifts: Vec<Gift>,
    asks: &dyn Asks,
) -> Result<Vec<PromptAttachment>, RpcError> {
    let mut held = Vec::new();
    for gift in gifts {
        let called = gift.called();
        let written = match &gift.what {
            What::At(_) => None,
            What::Bytes(bytes) => Some(Written::holding(bytes).map_err(|why| {
                RpcError::internal(format!("{called} could not be kept to be given: {why}"))
            })?),
        };
        let path = match (&gift.what, &written) {
            (What::At(path), _) => path,
            (_, Some(written)) => &written.0,
            (What::Bytes(_), None) => unreachable!("written above"),
        };
        let mut sure = false;
        let mut password = None;
        let mut asked: Option<PasswordAsked<'_>> = None;
        loop {
            let answered = client
                .call(Request::SessionGiveFile(SessionGiveFileParams {
                    session_id: Some(session_id),
                    path: path.to_string_lossy().into_owned(),
                    name: gift.name.clone(),
                    password: password.clone(),
                    anyway: sure,
                }))
                .await
                .map_err(crate::adapter::host_error)?;
            let Response::SessionGiveFile(answered) = answered else {
                return Err(crate::adapter::mismatched("session.give_file"));
            };
            if !matches!(answered, SessionGiveFileResult::Locked)
                && let Some(asked) = asked.take()
            {
                asked.over(asks).await;
            }
            match answered {
                SessionGiveFileResult::Held { uri, .. } => {
                    held.push(PromptAttachment {
                        uri,
                        media_type: None,
                        text: String::new(),
                    });
                    break;
                }
                // Said where there is no session, which there is.
                SessionGiveFileResult::Seen { .. } => {
                    return Err(crate::adapter::mismatched("session.give_file"));
                }
                SessionGiveFileResult::Locked if asks.opens_pages() => {
                    let mut asking = match asked.take() {
                        Some(asked) => asked,
                        None => PasswordAsked::open(&called, asks).await.map_err(|why| {
                            RpcError::internal(format!(
                                "no page could be opened to ask for the password of {called}: \
                                 {why}"
                            ))
                        })?,
                    };
                    let Some(typed) = asking.next().await else {
                        return Err(RpcError::invalid_params(format!(
                            "{called} has a password, which was not given, and nothing was sent"
                        )));
                    };
                    password = Some(typed);
                    asked = Some(asking);
                }
                SessionGiveFileResult::Locked => {
                    return Err(RpcError::invalid_params(format!(
                        "{called} has a password, and this editor says it opens no page to ask \
                         for one: give the file in the shell, with `:attach`, in this same \
                         session"
                    )));
                }
                SessionGiveFileResult::Secret { why } => {
                    if !asks.anyway(&called, &why).await {
                        return Err(RpcError::invalid_params(format!(
                            "{called} was not given, and nothing was sent: it may hold a secret \
                             ({why})"
                        )));
                    }
                    sure = true;
                }
            }
        }
    }
    Ok(held)
}

/// A file's password asked for on a page.
struct PasswordAsked<'a> {
    page: Page,
    /// Which question it is to the editor.
    id: String,
    /// The last typed, its page waiting to say whether it was the one.
    last: Option<Typed>,
    /// Ends where the person declines it, at any time.
    declined: std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>,
}

impl<'a> PasswordAsked<'a> {
    async fn open(called: &str, asks: &'a dyn Asks) -> std::io::Result<Self> {
        let page = Page::open(called, PASSWORD_WAIT).await?;
        let address = page.address()?;
        let id = format!("password_{}", oath_core::ids::ArtifactId::generate());
        let message = format!(
            "{called} has a password. Type it on a page of this computer's: it goes to oath here \
             and is kept nowhere."
        );
        Ok(Self {
            page,
            id: id.clone(),
            last: None,
            declined: Box::pin(async move { asks.declines_page(&id, &address, &message).await }),
        })
    }

    /// The next one typed; none where they decline, or say nothing for too long.
    async fn next(&mut self) -> Option<String> {
        let typed = tokio::select! {
            typed = self.page.typed(self.last.take()) => typed.ok()?,
            () = &mut self.declined => return None,
            () = tokio::time::sleep(PASSWORD_WAIT) => return None,
        };
        let password = typed.password().to_owned();
        self.last = Some(typed);
        Some(password)
    }

    async fn over(mut self, asks: &dyn Asks) {
        if let Some(typed) = self.last.take() {
            typed.right().await;
        }
        asks.page_over(&self.id).await;
        self.page.ends();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What an editor sends is called as the file it was, or as its kind is, and a link is
    // taken as a file only where it is one from outside the folder.
    #[test]
    fn a_file_is_called_as_it_was_and_a_link_from_elsewhere_is_one() {
        for (uri, media_type, called) in [
            (None, "image/png", "picture.png"),
            (None, "audio/mpeg", "recording.mp3"),
            (
                Some("file:///a/my%20plan.pdf"),
                "application/pdf",
                "my plan.pdf",
            ),
            (Some("zed:///"), "image/jpeg", "picture.jpg"),
        ] {
            assert_eq!(Gift::sent(uri, Some(media_type), vec![1]).called(), called);
        }
        assert!(Gift::encoded(None, None, "not base64!").is_err());
        assert!(Gift::encoded(None, None, "").is_err());

        let (folder, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        for at in [&folder, &elsewhere] {
            std::fs::write(at.path().join("a b.pdf"), "x").unwrap();
        }
        let link = |at: &tempfile::TempDir, name| format!("file://{}/{name}", at.path().display());
        assert_eq!(
            from_elsewhere(&link(&elsewhere, "a%20b.pdf"), folder.path()),
            Some(elsewhere.path().join("a b.pdf"))
        );
        for none in [
            link(&folder, "a%20b.pdf"),
            link(&elsewhere, "gone.pdf"),
            "https://example.com/a.pdf".to_owned(),
        ] {
            assert_eq!(from_elsewhere(&none, folder.path()), None, "{none}");
        }
    }

    /// A host on a socket of its own that opens a file with one password.
    async fn host(folder: &Path) -> Client {
        use oath_protocol::command::Method;
        use oath_protocol::envelope::{
            CommandEnvelope, HelloResult, ProtocolVersion, ResponseEnvelope,
        };
        let endpoint = oath_protocol::transport::Endpoint::unix(folder.join("s"));
        let listener = oath_protocol::transport::listen(&endpoint).unwrap();
        tokio::spawn(async move {
            let (mut reader, mut writer) = listener.accept().await.unwrap();
            while let Ok(Some(command)) = reader.read::<CommandEnvelope>().await {
                let response = match command.method {
                    Method::ConnectionHello => Response::ConnectionHello(HelloResult {
                        protocol: ProtocolVersion::CURRENT,
                        server_name: "test host".to_owned(),
                        capabilities: Vec::new(),
                    }),
                    _ if command.params["password"] == "open sesame" => {
                        Response::SessionGiveFile(SessionGiveFileResult::Held {
                            uri: "oath:artifact_a".into(),
                            name: "plan.pdf".into(),
                            described: "a PDF of 2 pages".into(),
                            bytes: 9,
                        })
                    }
                    _ => Response::SessionGiveFile(SessionGiveFileResult::Locked),
                };
                let mut typed = serde_json::to_value(&response).unwrap();
                let answered = ResponseEnvelope {
                    protocol: ProtocolVersion::CURRENT.major,
                    id: command.id,
                    result: Some(typed["result"].take()),
                    error: None,
                };
                writer.write(&answered).await.unwrap();
            }
        });
        Client::connect(&endpoint, "test", Vec::new())
            .await
            .unwrap()
            .0
    }

    /// A person who types `types` on the page they are shown, or declines it.
    #[derive(Default)]
    struct Person {
        opens_pages: bool,
        types: Vec<&'static str>,
        shown: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Asks for Person {
        async fn anyway(&self, _: &str, _: &str) -> bool {
            false
        }
        fn opens_pages(&self) -> bool {
            self.opens_pages
        }
        async fn declines_page(&self, id: &str, address: &str, message: &str) {
            self.shown.lock().unwrap().push(format!("{id} {message}"));
            if self.types.is_empty() {
                return;
            }
            let (_, word) = crate::page::tests::opened(address).await;
            for typed in &self.types {
                crate::page::tests::asked(address, "POST", &word, &format!("password={typed}"))
                    .await;
            }
            std::future::pending::<()>().await;
        }
        async fn page_over(&self, id: &str) {
            self.shown.lock().unwrap().push(format!("{id} over"));
        }
    }

    // A file's password is typed on a page of this computer's, again where it was not the one,
    // and told to nothing the editor hears; one not given, or an editor that opens no page,
    // sends nothing and says so.
    #[tokio::test]
    async fn a_files_password_is_asked_for_on_a_page_the_editor_opens() {
        let folder = tempfile::tempdir().unwrap();
        let client = host(folder.path()).await;
        let gift = || vec![Gift::sent(Some("plan.pdf"), None, b"%PDF".to_vec())];
        let session = SessionId::generate();
        let person = Person {
            opens_pages: true,
            types: vec!["guess", "open+sesame"],
            ..Person::default()
        };
        let given = give(&client, session, gift(), &person).await.unwrap();
        assert_eq!(given[0].uri, "oath:artifact_a");
        let shown = person.shown.lock().unwrap().clone();
        let [asked, over] = shown.as_slice() else {
            panic!("asked once: {shown:?}");
        };
        let id = over.strip_suffix(" over").unwrap();
        assert!(asked.starts_with(&format!("{id} plan.pdf has a password")));
        assert!(!format!("{shown:?}").contains("sesame"));
        for (opens_pages, why) in [(true, "nothing was sent"), (false, "in the shell")] {
            let person = Person {
                opens_pages,
                ..Person::default()
            };
            let refused = give(&client, session, gift(), &person).await.unwrap_err();
            assert!(refused.message.contains(why), "{}", refused.message);
        }
    }
}
