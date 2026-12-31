//! The files a person gives with their next message.
//!
//! `:attach <path>` hands one to the host, which reads it as they do and says at once what
//! it is; `:attach` alone gives the picture on the clipboard. One with a password asks for
//! it, unseen as it is typed and kept nowhere; one that looks like it holds a secret asks
//! whether to give it all the same. Until the message is sent each may be left out
//! (`:detach`), and a message is sent only once every file asked for has been answered.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::ids::SessionId;
use oath_protocol::client::Client;
use oath_protocol::command::{
    PromptAttachment, Request, Response, SessionGiveFileParams, SessionGiveFileResult,
};

use crate::Renderer;

/// What is said where there is no picture on the clipboard.
const NO_PICTURE: &str = "there is no picture on the clipboard, or neither `wl-paste` nor `xclip` \
                          is here to read it: `:attach <path>` gives a file";

/// A file written only to be given: gone once nothing asks for it.
#[derive(Debug, PartialEq, Eq)]
struct Ours(PathBuf);

impl Drop for Ours {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A file a person asked to give.
#[derive(Clone, PartialEq, Eq)]
pub struct Wanted {
    path: PathBuf,
    /// What it is called, where that is not its file's name.
    name: Option<String>,
    password: Option<String>,
    anyway: bool,
    /// Whether the person was told what it is, before there was a session to give it to.
    told: bool,
    /// Where it was written only to be given.
    ours: Option<Arc<Ours>>,
}

/// Written by hand: a password is in no log.
impl std::fmt::Debug for Wanted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wanted")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Wanted {
    fn named(path: PathBuf) -> Self {
        Self {
            path,
            name: None,
            password: None,
            anyway: false,
            told: false,
            ours: None,
        }
    }

    /// What it is called, as a person reads it.
    fn shown(&self) -> String {
        let name = self.name.clone().or_else(|| {
            self.path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        });
        oath_core::text::reveal(&name.unwrap_or_else(|| "it".to_owned())).into_owned()
    }

    /// Its name and size, or why it cannot be given.
    ///
    /// # Errors
    ///
    /// Where it is no file this person can see.
    fn seen(&self) -> Result<String, String> {
        match std::fs::metadata(&self.path) {
            Ok(found) if found.is_file() => Ok(format!("{}, {}", self.shown(), size(found.len()))),
            Ok(_) => Err(format!("{} is not a file", self.shown())),
            Err(error) => Err(format!("{} could not be read: {error}", self.shown())),
        }
    }
}

/// What the host said of one.
#[derive(Debug)]
pub(crate) struct Answered {
    wanted: Wanted,
    said: Result<SessionGiveFileResult, String>,
}

/// One held for the next message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldFile {
    uri: String,
    name: String,
    /// Itself, where there is no session yet to hold it.
    wanted: Option<Wanted>,
}

/// What the next line typed answers.
#[derive(Debug)]
enum Asking {
    /// The password of a file that has one.
    Password(Wanted),
    /// Whether to give one that looks like it holds a secret.
    Anyway(Wanted),
    /// Whether the files a line named, and nothing else, are to be attached: what they are,
    /// and the line.
    Attach(Vec<Wanted>, String),
}

/// What a line typed came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Typed {
    /// Nothing was asked: it is what it says.
    Line,
    /// It answered what was asked.
    Answer,
    /// It answered that this line is a message, and no file.
    Message(String),
}

/// The files of a person's next message.
#[derive(Debug, Default)]
pub(crate) struct Giving {
    held: Vec<HeldFile>,
    /// Those asked for that are still being found, the clipboard's picture among them.
    expected: usize,
    queue: VecDeque<Wanted>,
    under_way: bool,
    asking: Option<Asking>,
    /// Messages typed before every file asked for was answered.
    waiting: VecDeque<String>,
    /// Whether one asked for since the last message was sent was not attached.
    left_out: bool,
}

/// The file `written` names as a person writes or drops one: in quotes, with its spaces
/// escaped, as a `file://` address, below `~`, or from `folder`.
#[must_use]
pub fn path_of(written: &str, folder: Option<&Path>) -> Option<PathBuf> {
    let written = written.trim();
    if written.is_empty() || written.contains('\n') {
        return None;
    }
    let quoted = ['"', '\'']
        .into_iter()
        .find_map(|quote| written.strip_prefix(quote)?.strip_suffix(quote));
    let plain = match quoted {
        Some(within) => within.to_owned(),
        None => match written.strip_prefix("file://") {
            Some(address) => unescaped(address.strip_prefix("localhost").unwrap_or(address))?,
            // A shell's escapes, which a terminal writes for a file dropped on it.
            None => {
                let mut out = String::with_capacity(written.len());
                let mut letters = written.chars();
                while let Some(letter) = letters.next() {
                    out.push(if letter == '\\' {
                        letters.next().unwrap_or('\\')
                    } else {
                        letter
                    });
                }
                out
            }
        },
    };
    let path = match plain.strip_prefix("~/") {
        Some(rest) => PathBuf::from(std::env::var_os("HOME")?).join(rest),
        None => PathBuf::from(plain),
    };
    if path.is_absolute() {
        return Some(path);
    }
    Some(match folder {
        Some(folder) => folder.join(path),
        None => std::path::absolute(path).ok()?,
    })
}

/// `address` with each `%XX` its byte.
fn unescaped(address: &str) -> Option<String> {
    let bytes = address.as_bytes();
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

/// `bytes` as a person reads a size.
#[must_use]
pub fn size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} bytes"),
        1_000..1_000_000 => format!("{} KB", bytes.div_ceil(1_000)),
        _ => format!("{}.{} MB", bytes / 1_000_000, bytes % 1_000_000 / 100_000),
    }
}

/// How long the clipboard is waited for: a program that offers a picture and hangs is not
/// waited for without end.
const CLIPBOARD_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The picture on the clipboard, written to a file of the person's own: by `wl-paste`, or by
/// `xclip`.
async fn clipboard() -> Option<Wanted> {
    use std::os::unix::fs::OpenOptionsExt as _;
    async fn run(program: &str, arguments: &[&str]) -> Option<Vec<u8>> {
        let ran = tokio::process::Command::new(program)
            .args(arguments)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        let ran = tokio::time::timeout(CLIPBOARD_WAIT, ran).await.ok()?.ok()?;
        (ran.status.success() && !ran.stdout.is_empty()).then_some(ran.stdout)
    }
    // As the picture's own file, where the clipboard offers more than one kind.
    fn of(offered: &[u8]) -> Option<(&'static str, &'static str)> {
        let offered = String::from_utf8_lossy(offered);
        [
            ("image/png", "png"),
            ("image/jpeg", "jpg"),
            ("image/webp", "webp"),
            ("image/gif", "gif"),
        ]
        .into_iter()
        .find(|(kind, _)| offered.lines().any(|line| line.trim() == *kind))
    }
    let mut read = None;
    if let Some((kind, ending)) = run("wl-paste", &["--list-types"])
        .await
        .and_then(|offered| of(&offered))
    {
        read = run("wl-paste", &["--no-newline", "--type", kind])
            .await
            .map(|bytes| (bytes, ending));
    }
    if read.is_none() {
        let asked = ["-selection", "clipboard", "-o", "-t"];
        let offered = run("xclip", &[&asked[..], &["TARGETS"]].concat()).await?;
        let (kind, ending) = of(&offered)?;
        read = run("xclip", &[&asked[..], &[kind]].concat())
            .await
            .map(|bytes| (bytes, ending));
    }
    let (bytes, ending) = read?;
    let folder = std::env::var_os("XDG_RUNTIME_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let path = folder.join(format!(
        "oath-clipboard-{}.{ending}",
        oath_core::ids::ArtifactId::generate()
    ));
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .ok()?;
    let ours = Arc::new(Ours(path.clone()));
    std::fs::write(&path, bytes).ok()?;
    Some(Wanted {
        name: Some(format!("clipboard.{ending}")),
        ours: Some(ours),
        ..Wanted::named(path)
    })
}

/// The files `written` names that are there: one, or several as a terminal writes those
/// dropped on it together, and none where any is not.
#[must_use]
pub fn found(written: &str, folder: Option<&Path>) -> Vec<Wanted> {
    let there = |path: Option<PathBuf>| path.filter(|path| path.is_file()).map(Wanted::named);
    if let Some(one) = there(path_of(written, folder)) {
        return vec![one];
    }
    let lines: Option<Vec<Wanted>> = written
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| there(path_of(line, folder)))
        .collect();
    let words = || {
        words_of(written)
            .iter()
            .map(|word| there(path_of(word, folder)))
            .collect::<Option<Vec<Wanted>>>()
    };
    lines.or_else(words).unwrap_or_default()
}

/// `written` cut where a shell would cut it, each part with its own quotes and escapes.
fn words_of(written: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut quote = None;
    let mut letters = written.chars();
    while let Some(letter) = letters.next() {
        let word = words.last_mut().expect("one at least");
        match letter {
            '\\' if quote != Some('\'') => {
                word.push(letter);
                word.extend(letters.next());
            }
            '"' | '\'' if quote.is_none() => {
                quote = Some(letter);
                word.push(letter);
            }
            _ if quote == Some(letter) => {
                quote = None;
                word.push(letter);
            }
            _ if letter.is_whitespace() && quote.is_none() => words.push(String::new()),
            _ => word.push(letter),
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Whether `written` reads as the paths of files, each line of it: worth looking for them.
#[must_use]
pub fn may_be_files(written: &str) -> bool {
    /// Past this it is a text somebody pasted, not the paths of files.
    const MOST: usize = 16 * 1024;
    let mut lines = written.lines().filter(|line| !line.trim().is_empty());
    let one = lines.clone().count() == 1;
    written.len() <= MOST
        && lines.all(|line| {
            let line = line.trim_start();
            one || ["/", "~/", "file://", "'/", "\"/"]
                .iter()
                .any(|begins| line.starts_with(begins))
        })
}

/// What `written`, pasted or dropped where a message is typed, would attach, as the offer
/// says it: nothing where it names no file that is there. Only their names and sizes are
/// read.
#[must_use]
pub fn offered(written: &str, folder: Option<&Path>) -> Option<String> {
    if !may_be_files(written) {
        return None;
    }
    match found(written, folder).as_slice() {
        [] => None,
        [one] => one.seen().ok(),
        several => Some(format!("{} files", several.len())),
    }
}

/// What `:attach` with `rest` after it gives, in a session of `folder`.
///
/// # Errors
///
/// Why it gives nothing.
pub(crate) async fn wanted(rest: &str, folder: Option<&Path>) -> Result<Vec<Wanted>, String> {
    if rest.is_empty() {
        return clipboard()
            .await
            .map(|picture| vec![picture])
            .ok_or_else(|| NO_PICTURE.to_owned());
    }
    let there = found(rest, folder);
    if !there.is_empty() {
        return Ok(there);
    }
    // The host says what is wrong with one that is not there.
    path_of(rest, folder)
        .map(|path| vec![Wanted::named(path)])
        .ok_or_else(|| "write a file's path after `:attach`".to_owned())
}

impl Giving {
    /// Ask the host for `wanted` once those before it are answered.
    pub(crate) fn add(&mut self, wanted: Wanted) {
        self.queue.push_back(wanted);
    }

    /// One was asked for and is being found: [`Self::came`] says what came of it.
    pub(crate) const fn expect(&mut self) {
        self.expected += 1;
    }

    /// What came of one asked for.
    pub(crate) fn came<R: Renderer>(
        &mut self,
        wanted: Result<Vec<Wanted>, String>,
        renderer: &mut R,
    ) {
        self.expected = self.expected.saturating_sub(1);
        match wanted {
            Ok(wanted) => self.queue.extend(wanted),
            Err(why) => {
                renderer.line(&format!("(not attached: {why})"));
                self.left_out = true;
            }
        }
    }

    /// Hand the next file to the host, where none is under way and nothing is asked: its
    /// answer comes on `sent`. With no session yet, only what it is is asked.
    pub(crate) fn go_on(
        &mut self,
        client: &Arc<Client>,
        session_id: Option<SessionId>,
        sent: &tokio::sync::mpsc::Sender<Answered>,
    ) {
        if self.under_way || self.asking.is_some() {
            return;
        }
        let Some(wanted) = self.queue.pop_front() else {
            return;
        };
        self.under_way = true;
        let (client, sent) = (Arc::clone(client), sent.clone());
        tokio::spawn(async move {
            let called = client
                .call(Request::SessionGiveFile(SessionGiveFileParams {
                    session_id,
                    path: wanted.path.to_string_lossy().into_owned(),
                    name: wanted.name.clone(),
                    password: wanted.password.clone(),
                    anyway: wanted.anyway,
                }))
                .await;
            let said = match called {
                Ok(Response::SessionGiveFile(result)) => Ok(result),
                Ok(_) => Err("the host answered something else".to_owned()),
                Err(error) => Err(crate::shell::said_by_host(&error)),
            };
            let _ = sent.send(Answered { wanted, said }).await;
        });
    }

    /// Show what the host said of a file, and ask what it needs.
    pub(crate) fn answered<R: Renderer>(&mut self, answered: Answered, renderer: &mut R) {
        self.under_way = false;
        let Answered { wanted, said } = answered;
        let name = wanted.shown();
        match said {
            Ok(SessionGiveFileResult::Held {
                uri,
                name,
                described,
                bytes,
            }) => {
                if !wanted.told {
                    renderer.line(&with_the_next(&name, &described, bytes));
                }
                self.held.push(HeldFile {
                    uri,
                    name,
                    wanted: None,
                });
                self.show(renderer);
            }
            Ok(SessionGiveFileResult::Seen {
                name,
                described,
                bytes,
            }) => {
                renderer.line(&with_the_next(&name, &described, bytes));
                self.held.push(HeldFile {
                    uri: String::new(),
                    name,
                    wanted: Some(Wanted {
                        told: true,
                        ..wanted
                    }),
                });
                self.show(renderer);
            }
            Ok(SessionGiveFileResult::Locked) => {
                let again = if wanted.password.is_some() {
                    "that is not its password; "
                } else {
                    ""
                };
                renderer.asks(
                    &format!(
                        "{again}{name} has a password: type it, kept nowhere, or Enter alone to \
                         leave the file out"
                    ),
                    true,
                );
                self.asking = Some(Asking::Password(wanted));
            }
            Ok(SessionGiveFileResult::Secret { why }) => {
                renderer.asks(
                    &format!(
                        "{name} may hold a secret: {}. Give it to the model all the same? y or n",
                        oath_core::text::reveal(&why)
                    ),
                    false,
                );
                self.asking = Some(Asking::Anyway(wanted));
            }
            Err(why) => {
                renderer.line(&format!("(not attached: {why})"));
                self.left_out = true;
            }
        }
    }

    /// Take `line` as the answer to what was asked, where anything was.
    pub(crate) fn typed<R: Renderer>(&mut self, line: &str, renderer: &mut R) -> Typed {
        let Some(asking) = self.asking.take() else {
            return Typed::Line;
        };
        renderer.asked_no_more();
        let yes = matches!(line.trim().to_lowercase().as_str(), "y" | "yes");
        let wanted = match asking {
            Asking::Password(wanted) => (!line.is_empty()).then(|| Wanted {
                password: Some(line.to_owned()),
                ..wanted
            }),
            Asking::Anyway(wanted) => yes.then(|| Wanted {
                anyway: true,
                ..wanted
            }),
            Asking::Attach(wanted, _) if yes => {
                self.queue.extend(wanted);
                return Typed::Answer;
            }
            Asking::Attach(_, line) => return Typed::Message(line),
        };
        match wanted {
            Some(wanted) => self.queue.push_front(wanted),
            None => {
                renderer.line("(left out)");
                self.left_out = true;
            }
        }
        Typed::Answer
    }

    /// Whether `line` names files and nothing else, as one pasted or dropped on a terminal
    /// does: asked about rather than sent, where nothing else was offered.
    pub(crate) fn offers<R: Renderer>(
        &mut self,
        line: &str,
        folder: Option<&Path>,
        renderer: &mut R,
    ) -> bool {
        let dropped = ["/", "~/", "file://", "'/", "\"/"]
            .iter()
            .any(|begins| line.starts_with(begins));
        if !dropped || self.asking.is_some() || !renderer.asks_of_paths() {
            return false;
        }
        let Some(what) = offered(line, folder) else {
            return false;
        };
        renderer.asks(
            &format!("attach {what} to your next message? y, or n to send what you typed as one"),
            false,
        );
        self.asking = Some(Asking::Attach(found(line, folder), line.to_owned()));
        true
    }

    /// Leave out the file called `name`, or all where none is named.
    pub(crate) fn leave<R: Renderer>(&mut self, name: &str, renderer: &mut R) {
        let before = self.held.len();
        if name.is_empty() {
            self.held.clear();
        } else {
            self.held.retain(|file| file.name != name);
        }
        renderer.line(&match before - self.held.len() {
            0 => "(no such file is with your next message)".to_owned(),
            1 => "(left out)".to_owned(),
            left => format!("({left} files left out)"),
        });
        self.show(renderer);
    }

    /// Whether every file asked for was answered, so that a message may go.
    fn settled(&self) -> bool {
        self.expected == 0 && !self.under_way && self.asking.is_none() && self.queue.is_empty()
    }

    /// `line`, to be sent now, or kept until every file asked for is answered.
    pub(crate) fn message(&mut self, line: String) -> Option<String> {
        if self.settled() {
            self.left_out = false;
            return Some(line);
        }
        self.waiting.push_back(line);
        None
    }

    /// The next message that waited, once it can go. One that waited for a file that was
    /// then not attached is given back instead: it may be about that file.
    pub(crate) fn waited<R: Renderer>(&mut self, renderer: &mut R) -> Option<String> {
        if !self.settled() {
            return None;
        }
        let line = self.waiting.pop_front()?;
        if std::mem::take(&mut self.left_out) {
            renderer.unsent(&line);
            return None;
        }
        Some(line)
    }

    /// Whether a message waits for a file.
    pub(crate) fn holds(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// The files for the message sent now, with what names each to the host.
    pub(crate) fn take<R: Renderer>(&mut self, renderer: &mut R) -> Vec<HeldFile> {
        let held = std::mem::take(&mut self.held);
        if !held.is_empty() {
            self.show(renderer);
        }
        held
    }

    /// The files given before there was a session, to be given to the one their message
    /// makes.
    pub(crate) fn wanted(&mut self) -> Vec<Wanted> {
        std::mem::take(&mut self.held)
            .into_iter()
            .filter_map(|held| held.wanted)
            .collect()
    }

    /// Files of a message that was refused are the next one's again.
    pub(crate) fn put_back<R: Renderer>(&mut self, files: Vec<HeldFile>, renderer: &mut R) {
        if !files.is_empty() {
            self.held.splice(0..0, files);
            self.show(renderer);
        }
    }

    fn show<R: Renderer>(&self, renderer: &mut R) {
        let names: Vec<String> = self
            .held
            .iter()
            .map(|file| oath_core::text::reveal(&file.name).into_owned())
            .collect();
        renderer.with_next(&names);
    }
}

fn with_the_next(name: &str, described: &str, bytes: u64) -> String {
    format!(
        "(with your next message: {}, {}, {}; `:detach` leaves it out)",
        oath_core::text::reveal(name),
        oath_core::text::reveal(described),
        size(bytes)
    )
}

/// What names `files` in the prompt they go with.
pub(crate) fn attachments(files: &[HeldFile]) -> Vec<PromptAttachment> {
    files
        .iter()
        .map(|file| PromptAttachment {
            uri: file.uri.clone(),
            media_type: None,
            text: String::new(),
        })
        .collect()
}

/// What a person types is not shown at their terminal while this stands: a password.
/// Nothing where standard input is no terminal.
#[derive(Debug)]
pub struct Unseen(Option<rustix::termios::Termios>);

impl Unseen {
    /// Stop showing what is typed.
    #[must_use]
    pub fn begin() -> Self {
        use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
        let stdin = std::io::stdin();
        let before = tcgetattr(&stdin).ok();
        if let Some(before) = &before {
            let mut quiet = before.clone();
            quiet.local_modes.remove(LocalModes::ECHO);
            let _ = tcsetattr(&stdin, OptionalActions::Now, &quiet);
        }
        Self(before)
    }
}

impl Drop for Unseen {
    fn drop(&mut self) {
        use rustix::termios::{OptionalActions, tcsetattr};
        if let Some(before) = &self.0 {
            let _ = tcsetattr(std::io::stdin(), OptionalActions::Now, before);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Said {
        lines: Vec<String>,
        asked: Vec<(String, bool)>,
        with: Vec<Vec<String>>,
        unsent: Vec<String>,
    }

    impl Renderer for Said {
        fn line(&mut self, text: &str) {
            self.lines.push(text.to_owned());
        }
        fn asks(&mut self, label: &str, hidden: bool) {
            self.asked.push((label.to_owned(), hidden));
        }
        fn asks_of_paths(&self) -> bool {
            true
        }
        fn with_next(&mut self, files: &[String]) {
            self.with.push(files.to_vec());
        }
        fn unsent(&mut self, message: &str) {
            self.unsent.push(message.to_owned());
        }
    }

    // A path is read however a person writes one or a terminal writes one dropped on it.
    #[test]
    fn a_path_is_read_as_it_is_written_or_dropped() {
        let folder = Path::new("/work");
        for (written, path) in [
            ("report.pdf", "/work/report.pdf"),
            ("/a/my report.pdf", "/a/my report.pdf"),
            ("'/a/my report.pdf'", "/a/my report.pdf"),
            ("/a/my\\ report.pdf ", "/a/my report.pdf"),
            ("file:///a/my%20report.pdf", "/a/my report.pdf"),
        ] {
            assert_eq!(
                path_of(written, Some(folder)),
                Some(PathBuf::from(path)),
                "{written}"
            );
        }
        for none in ["", "a\nb", "file:///a%zz"] {
            assert_eq!(path_of(none, Some(folder)), None, "{none:?}");
        }
    }

    // Several dropped together are each found, a file whose name has spaces is one, and what
    // names anything that is not there is no offer.
    #[test]
    fn files_dropped_together_are_each_found_and_only_where_all_are_there() {
        let folder = tempfile::tempdir().unwrap();
        for name in ["a b.pdf", "c.png"] {
            std::fs::write(folder.path().join(name), "twelve bytes").unwrap();
        }
        let here = Some(folder.path());
        assert_eq!(
            offered("a b.pdf", here).as_deref(),
            Some("a b.pdf, 12 bytes")
        );
        let at = folder.path().display();
        for both in [
            "'a b.pdf' c.png".to_owned(),
            "a\\ b.pdf c.png ".to_owned(),
            format!("{at}/a b.pdf\n{at}/c.png\n"),
        ] {
            assert_eq!(offered(&both, here).as_deref(), Some("2 files"), "{both}");
        }
        for none in ["c.png d.png", "look at c.png", "", "."] {
            assert_eq!(offered(none, here), None, "{none}");
        }
    }

    // A password asked for is asked unseen, and again where it was another; a file that may
    // hold a secret waits for a yes; and nothing is sent while either is open.
    #[test]
    fn what_a_file_needs_is_asked_before_anything_is_sent() {
        let mut giving = Giving::default();
        let mut said = Said::default();
        let locked = |wanted| Answered {
            wanted,
            said: Ok(SessionGiveFileResult::Locked),
        };
        assert_eq!(giving.typed("hello", &mut said), Typed::Line);
        giving.answered(locked(Wanted::named("/a/plan.pdf".into())), &mut said);
        assert!(said.asked[0].0.starts_with("plan.pdf has a password"));
        assert!(said.asked[0].1, "unseen");
        assert!(!giving.settled());
        assert_eq!(giving.typed("guess", &mut said), Typed::Answer);
        let again = giving.queue.pop_front().unwrap();
        assert_eq!(again.password.as_deref(), Some("guess"));
        assert!(!format!("{again:?}").contains("guess"));
        giving.answered(locked(again), &mut said);
        assert!(said.asked[1].0.starts_with("that is not its password"));
        assert_eq!(giving.typed("", &mut said), Typed::Answer);
        assert!(giving.settled(), "left out");

        giving.answered(
            Answered {
                wanted: Wanted::named("/a/.env".into()),
                said: Ok(SessionGiveFileResult::Secret {
                    why: "its name".into(),
                }),
            },
            &mut said,
        );
        assert_eq!(giving.typed("Yes", &mut said), Typed::Answer);
        assert!(giving.queue.pop_front().unwrap().anyway);

        let held = |name: &str| Answered {
            wanted: Wanted::named(format!("/a/{name}").into()),
            said: Ok(SessionGiveFileResult::Held {
                uri: format!("oath:{name}"),
                name: name.into(),
                described: "a PDF of 2 pages".into(),
                bytes: 2_150_000,
            }),
        };
        giving.answered(held("a.pdf"), &mut said);
        giving.answered(held("b.pdf"), &mut said);
        assert!(
            said.lines
                .iter()
                .any(|line| line.contains("a.pdf, a PDF of 2 pages, 2.1 MB")),
            "{:?}",
            said.lines
        );
        giving.leave("a.pdf", &mut said);
        let sent = giving.take(&mut said);
        assert_eq!(attachments(&sent)[0].uri, "oath:b.pdf");
        assert_eq!(said.with.last().unwrap().len(), 0);
        giving.put_back(sent, &mut said);
        assert_eq!(said.with.last().unwrap(), &["b.pdf"]);
    }

    // A line that is a file's path and nothing else is asked about in the line shell: attached
    // with a yes, and with a no the message it is.
    #[test]
    fn a_line_that_is_only_a_path_is_asked_about() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("a.png");
        std::fs::write(&path, "twelve bytes").unwrap();
        let line = path.display().to_string();
        let mut giving = Giving::default();
        let mut said = Said::default();
        assert!(!giving.offers(&format!("look at {line}"), None, &mut said));
        assert!(!giving.offers("/no/such/file", None, &mut said));
        assert!(giving.offers(&line, None, &mut said));
        assert!(said.asked[0].0.starts_with("attach a.png, 12 bytes"));
        assert_eq!(giving.typed("n", &mut said), Typed::Message(line.clone()));
        assert!(giving.settled());
        assert!(giving.offers(&line, None, &mut said));
        assert_eq!(giving.typed("y", &mut said), Typed::Answer);
        assert_eq!(giving.queue.pop_front(), Some(Wanted::named(path)));
    }

    // A message typed before a file is answered waits for it, and is given back where the
    // file was then not attached, since it may be about it.
    #[test]
    fn a_message_waits_for_the_files_it_goes_with() {
        let mut giving = Giving::default();
        let mut said = Said::default();
        assert_eq!(giving.message("hello".into()).as_deref(), Some("hello"));
        for (outcome, sent) in [
            (
                Ok(SessionGiveFileResult::Held {
                    uri: "oath:a".into(),
                    name: "a.pdf".into(),
                    described: "a PDF of 1 page".into(),
                    bytes: 10,
                }),
                true,
            ),
            (Err("a.pdf could not be read".to_owned()), false),
        ] {
            giving.under_way = true;
            assert_eq!(giving.message("what is it?".into()), None);
            assert_eq!(giving.waited(&mut said), None);
            giving.answered(
                Answered {
                    wanted: Wanted::named("/a/a.pdf".into()),
                    said: outcome,
                },
                &mut said,
            );
            assert!(giving.holds());
            assert_eq!(giving.waited(&mut said).is_some(), sent);
        }
        assert_eq!(said.unsent, ["what is it?"]);
        assert!(!giving.holds());
    }
}
