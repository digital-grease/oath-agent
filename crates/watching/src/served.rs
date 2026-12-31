//! The page served, on the loopback, to its person alone.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use oath_core::ids::BrowserId;
use oath_protocol::watching::{
    BrowserGiveBackParams, BrowserInput, BrowserLookParams, BrowserNamedParams,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::watched::Watched;

const PAGE: &str = include_str!("page/page.html");
const LOOKS: &str = include_str!("page/page.css");
const SCRIPT: &str = include_str!("page/page.js");

/// The most a request to it is read of. **Provisional**: a hundred inputs, one of them a long
/// paste, or a part of a file.
const MOST: usize = 768 * 1024;

/// How long one request is waited for.
const PATIENCE: Duration = Duration::from_secs(10);

/// The page, until it is let go of.
#[derive(Debug)]
pub struct Page {
    listener: TcpListener,
    at: String,
    door: Arc<Door>,
}

/// Who is let in.
#[derive(Debug)]
struct Door {
    /// The key of its address, until it is given.
    key: Mutex<Option<String>>,
    /// What the page that gave it has.
    secret: String,
}

/// A request that was asked.
#[derive(Debug)]
struct Asked {
    method: String,
    path: String,
    host: Option<String>,
    origin: Option<String>,
    secret: Option<String>,
    body: Vec<u8>,
}

/// What it is answered.
struct Answer {
    status: &'static str,
    kind: &'static str,
    body: Vec<u8>,
}

impl Answer {
    fn of(kind: &'static str, body: &str) -> Self {
        Self {
            status: "200 OK",
            kind,
            body: body.as_bytes().to_vec(),
        }
    }

    fn refused(status: &'static str, why: &str) -> Self {
        Self {
            status,
            kind: "application/json",
            body: json!({ "why": why }).to_string().into_bytes(),
        }
    }
}

fn random() -> std::io::Result<String> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| std::io::Error::other("this machine gives no random bytes"))?;
    Ok(bytes.iter().fold(String::new(), |mut all, byte| {
        use std::fmt::Write as _;
        let _ = write!(all, "{byte:02x}");
        all
    }))
}

/// Whether two secrets are one, told in as long whatever they are.
fn is_the_same(one: &str, other: &str) -> bool {
    one.len() == other.len()
        && one
            .bytes()
            .zip(other.bytes())
            .fold(0, |unlike, (a, b)| unlike | (a ^ b))
            == 0
}

impl Page {
    /// A page nobody has been let in to yet.
    ///
    /// # Errors
    ///
    /// Why this machine gives it no place.
    pub async fn open() -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let at = listener.local_addr()?.to_string();
        Ok(Self {
            listener,
            at,
            door: Arc::new(Door {
                key: Mutex::new(Some(random()?)),
                secret: random()?,
            }),
        })
    }

    /// Its address, with the key that lets one page in. None once it was given.
    #[must_use]
    pub fn address(&self) -> Option<String> {
        let key = self.door.key.lock().unwrap_or_else(PoisonError::into_inner);
        (key.as_ref()).map(|key| format!("http://{}/#{key}", self.at))
    }

    /// Its port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.listener.local_addr().map_or(0, |at| at.port())
    }

    /// Serve it, of `watched`, until `over` is `true` or whoever tells that is gone.
    pub async fn serve(self, watched: Arc<dyn Watched>, mut over: watch::Receiver<bool>) {
        let ends = async move {
            // Whoever would say so gone, it is over too.
            let _ = over.wait_for(|over| *over).await;
        };
        tokio::pin!(ends);
        loop {
            let came = tokio::select! {
                came = self.listener.accept() => came,
                () = &mut ends => return,
            };
            let stream = match came {
                Ok((stream, _)) => stream,
                Err(error) => {
                    tracing::debug!(%error, "somebody who came was not let in");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (door, watched, at) = (
                Arc::clone(&self.door),
                Arc::clone(&watched),
                self.at.clone(),
            );
            tokio::spawn(async move { answer(stream, &at, &door, watched.as_ref()).await });
        }
    }
}

async fn answer(mut stream: TcpStream, at: &str, door: &Door, watched: &dyn Watched) {
    let Ok(Some(asked)) = tokio::time::timeout(PATIENCE, read(&mut stream)).await else {
        return;
    };
    let answer = answered(&asked, at, door, watched).await;
    let head = format!(
        "HTTP/1.1 {}\r\ncontent-type: {}\r\ncontent-length: {}\r\ncache-control: no-store\r\n\
         referrer-policy: no-referrer\r\nx-content-type-options: nosniff\r\nx-frame-options: DENY\r\n\
         cross-origin-opener-policy: same-origin\r\ncross-origin-resource-policy: same-origin\r\n\
         content-security-policy: default-src 'none'; script-src 'self'; style-src 'self'; \
         img-src data:; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; \
         base-uri 'none'\r\nconnection: close\r\n\r\n",
        answer.status,
        answer.kind,
        answer.body.len()
    );
    let _ = tokio::time::timeout(PATIENCE, async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&answer.body).await?;
        stream.shutdown().await
    })
    .await;
}

async fn answered(asked: &Asked, at: &str, door: &Door, watched: &dyn Watched) -> Answer {
    // A name of another's that leads here is not this page's.
    if asked.host.as_deref() != Some(at) {
        return Answer::refused("421 Misdirected Request", "this is not where that is");
    }
    if asked.method == "GET" {
        return match asked.path.as_str() {
            "/" => Answer::of("text/html; charset=utf-8", PAGE),
            "/page.css" => Answer::of("text/css; charset=utf-8", LOOKS),
            "/page.js" => Answer::of("text/javascript; charset=utf-8", SCRIPT),
            _ => Answer::refused("404 Not Found", "there is nothing here"),
        };
    }
    let from_here = asked.origin.as_deref() == Some(format!("http://{at}").as_str());
    if asked.method != "POST" || !from_here {
        return Answer::refused("403 Forbidden", "that is asked from its own page alone");
    }
    if asked.path == "/begin" {
        let given = String::from_utf8_lossy(&asked.body).into_owned();
        let mut key = door.key.lock().unwrap_or_else(PoisonError::into_inner);
        if !key.as_ref().is_some_and(|key| is_the_same(key, &given)) {
            return Answer::refused("403 Forbidden", "its address was opened already");
        }
        *key = None;
        return Answer::of("text/plain", &door.secret);
    }
    if !(asked.secret.as_ref()).is_some_and(|secret| is_the_same(secret, &door.secret)) {
        return Answer::refused(
            "403 Forbidden",
            "this page was opened from an address used already; run `oath browser` again",
        );
    }
    let body = std::str::from_utf8(&asked.body).unwrap_or_default();
    match done(asked.path.trim_start_matches('/'), body, watched).await {
        Ok(came) => Answer::of("application/json", &came.to_string()),
        Err(why) => Answer::refused("409 Conflict", &why),
    }
}

#[derive(Deserialize)]
struct Inputs {
    browser_id: BrowserId,
    inputs: Vec<BrowserInput>,
}

async fn done(what: &str, body: &str, watched: &dyn Watched) -> Result<Value, String> {
    fn read<'a, T: Deserialize<'a>>(body: &'a str) -> Result<T, String> {
        serde_json::from_str(body).map_err(|error| error.to_string())
    }
    let written = |value: Result<Value, serde_json::Error>| value.map_err(|e| e.to_string());
    match what {
        "list" => Ok(json!({
            "browsers": watched.list().await?,
            "signing": watched.signing_in(),
        })),
        "look" => {
            let look: BrowserLookParams = read(body)?;
            let came = watched
                .look(look.browser_id, look.after, look.wait_ms)
                .await?;
            written(serde_json::to_value(came))
        }
        "take_over" => {
            let named: BrowserNamedParams = read(body)?;
            watched
                .take_over(named.browser_id)
                .await
                .map(|()| json!({}))
        }
        "give_back" => {
            let given: BrowserGiveBackParams = read(body)?;
            let came = watched.give_back(given.browser_id, given.of_mine).await?;
            written(serde_json::to_value(came))
        }
        "input" => {
            let Inputs { browser_id, inputs } = read(body)?;
            written(serde_json::to_value(
                watched.input(browser_id, inputs).await?,
            ))
        }
        "end" => {
            let named: BrowserNamedParams = read(body)?;
            watched.end(named.browser_id).await.map(|()| json!({}))
        }
        _ => Err("this page does nothing by that name".to_owned()),
    }
}

/// One request, within bounds; none for what is none.
async fn read(stream: &mut TcpStream) -> Option<Asked> {
    let mut all = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        if let Some(ends) = all.windows(4).position(|four| four == b"\r\n\r\n") {
            let head = std::str::from_utf8(&all[..ends]).ok()?;
            let mut lines = head.lines();
            let mut first = lines.next()?.split(' ');
            let mut asked = Asked {
                method: first.next()?.to_owned(),
                path: first.next()?.split('?').next()?.to_owned(),
                host: None,
                origin: None,
                secret: None,
                body: Vec::new(),
            };
            let mut length = 0usize;
            for (name, value) in lines.filter_map(|line| line.split_once(':')) {
                let value = value.trim();
                match name.to_ascii_lowercase().as_str() {
                    // One said twice is said by nobody who means it.
                    "host" if asked.host.is_some() => return None,
                    "host" => asked.host = Some(value.to_owned()),
                    "origin" => asked.origin = Some(value.to_owned()),
                    "x-oath" => asked.secret = Some(value.to_owned()),
                    "content-length" => length = value.parse().ok()?,
                    "transfer-encoding" => return None,
                    _ => {}
                }
            }
            let whole = (ends + 4).checked_add(length).filter(|all| *all <= MOST)?;
            if all.len() >= whole {
                asked.body = all[ends + 4..whole].to_vec();
                return Some(asked);
            }
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 || all.len() + read > MOST {
            return None;
        }
        all.extend_from_slice(&chunk[..read]);
    }
}

/// A page shown to its person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// Its address, good for one opening.
    pub address: String,
    /// Its port, for one who is at another machine and brings it to theirs.
    pub port: u16,
    /// Whether a browser of theirs was asked to open it.
    pub opened: bool,
}

/// How long the file that opens a page is there. **Provisional**.
const TO_OPEN: Duration = Duration::from_secs(60);

/// Serve a page of `watched` until `over` is `true` or whoever tells that is gone, opened in its
/// person's browser where it `opens`.
///
/// # Errors
///
/// Why this machine gives it no place.
pub async fn show(
    watched: Arc<dyn Watched>,
    opens: bool,
    over: watch::Receiver<bool>,
) -> std::io::Result<Shown> {
    let page = Page::open().await?;
    let address = page.address().unwrap_or_default();
    let port = page.port();
    tokio::spawn(page.serve(watched, over));
    let file = if opens {
        open_in_a_browser(&address).unwrap_or_else(|error| {
            tracing::debug!(%error, "no file could be written to open a page by");
            None
        })
    } else {
        None
    };
    let opened = file.is_some();
    if let Some(file) = file {
        tokio::spawn(async move {
            tokio::time::sleep(TO_OPEN).await;
            let _ = std::fs::remove_file(file);
        });
    }
    Ok(Shown {
        address,
        port,
        opened,
    })
}

/// Open `address` in its person's browser, by a file that only they can read, so that no program
/// sees it among another's arguments. The file is given; none where no browser could be started.
fn open_in_a_browser(address: &str) -> std::io::Result<Option<PathBuf>> {
    let folder = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|folder| folder.is_absolute() && folder.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let file = written(address, &folder)?;
    let opened = std::process::Command::new("xdg-open")
        .arg(&file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if opened.is_err() {
        let _ = std::fs::remove_file(&file);
        return Ok(None);
    }
    Ok(Some(file))
}

/// The file in `folder` that sends whoever opens it to `address`, its person's alone.
fn written(address: &str, folder: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = folder.join(format!("oath-browser-{}.html", &random()?[..16]));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)?
        .write_all(
            format!(
                "<!doctype html><meta charset=\"utf-8\"><title>oath</title><meta \
                 http-equiv=\"refresh\" content=\"0;url={address}\"><p>Opening the browser your \
                 agent has.</p>"
            )
            .as_bytes(),
        )?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use oath_protocol::watching::{BrowserInputResult, BrowserLookResult, BrowserSummary};

    use super::*;
    use oath_protocol::watching::BrowserGiveBackResult;

    /// A browser nobody has, which remembers what was done in it.
    #[derive(Default)]
    struct One(Mutex<Vec<String>>);

    #[async_trait]
    impl Watched for One {
        async fn list(&self) -> Result<Vec<BrowserSummary>, String> {
            Ok(Vec::new())
        }

        async fn look(&self, _: BrowserId, _: u64, _: u32) -> Result<BrowserLookResult, String> {
            Err("it is gone".to_owned())
        }

        async fn take_over(&self, _: BrowserId) -> Result<(), String> {
            Ok(())
        }

        async fn give_back(
            &self,
            _: BrowserId,
            _: Option<bool>,
        ) -> Result<BrowserGiveBackResult, String> {
            Ok(BrowserGiveBackResult {
                as_you_at: Some("example.com".to_owned()),
                asks_about: None,
            })
        }

        async fn input(
            &self,
            _: BrowserId,
            inputs: Vec<BrowserInput>,
        ) -> Result<BrowserInputResult, String> {
            self.0.lock().unwrap().push(format!("{inputs:?}"));
            Ok(BrowserInputResult::default())
        }

        async fn end(&self, _: BrowserId) -> Result<(), String> {
            Ok(())
        }
    }

    async fn ask(
        at: &str,
        method: &str,
        path: &str,
        headers: &str,
        body: &str,
    ) -> (String, String) {
        let mut stream = TcpStream::connect(at).await.unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\n{headers}content-length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut said = String::new();
        stream.read_to_string(&mut said).await.unwrap();
        let (head, body) = said.split_once("\r\n\r\n").unwrap();
        (head.to_owned(), body.to_owned())
    }

    // The key of its address lets one page in, once; nothing is answered to another host's name,
    // another page or a request without what that one page was given; and what anybody may read
    // says nothing of a browser.
    #[tokio::test]
    async fn one_page_is_let_in_once_and_nobody_else_is_answered() {
        let page = Page::open().await.unwrap();
        let address = page.address().unwrap();
        let (at, key) = address
            .strip_prefix("http://")
            .unwrap()
            .split_once("/#")
            .unwrap();
        let (at, key) = (at.to_owned(), key.to_owned());
        let one = Arc::new(One::default());
        let (_over, until) = watch::channel(false);
        tokio::spawn(page.serve(Arc::clone(&one) as Arc<dyn Watched>, until));

        let host = format!("host: {at}\r\n");
        let own = format!("{host}origin: http://{at}\r\n");
        let (head, body) = ask(&at, "GET", "/", &host, "").await;
        assert!(head.starts_with("HTTP/1.1 200") && body.contains("/page.js"));
        assert!(head.contains("frame-ancestors 'none'") && head.contains("no-store"));
        assert!(!body.contains(&key));
        for (path, kind) in [("/page.js", "javascript"), ("/page.css", "css")] {
            assert!(ask(&at, "GET", path, &host, "").await.0.contains(kind));
        }

        // By another name, from another page, or with a wrong key, nobody is let in.
        for (headers, body) in [
            ("host: evil.example\r\n".to_owned(), key.as_str()),
            (host.clone(), key.as_str()),
            (
                format!("{host}origin: http://evil.example\r\n"),
                key.as_str(),
            ),
            (own.clone(), "0"),
        ] {
            let (head, _) = ask(&at, "POST", "/begin", &headers, body).await;
            assert!(head.starts_with("HTTP/1.1 4"), "{headers}: {head}");
        }
        let (head, secret) = ask(&at, "POST", "/begin", &own, &key).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let (head, _) = ask(&at, "POST", "/begin", &own, &key).await;
        assert!(head.starts_with("HTTP/1.1 403"), "once: {head}");

        let id = BrowserId::generate();
        let input = json!({ "browser_id": id, "inputs": [{ "kind": "BACK" }] }).to_string();
        let (head, said) = ask(&at, "POST", "/input", &own, &input).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        assert!(said.contains("oath browser"));
        assert!(one.0.lock().unwrap().is_empty());
        let with = format!("{own}x-oath: {secret}\r\n");
        let (head, _) = ask(&at, "POST", "/input", &with, &input).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(*one.0.lock().unwrap(), ["[Back]"]);
        let named = json!({ "browser_id": id }).to_string();
        let (_, said) = ask(&at, "POST", "/give_back", &with, &named).await;
        assert_eq!(said, r#"{"as_you_at":"example.com"}"#);
        let (head, said) = ask(&at, "POST", "/look", &with, &named).await;
        assert!(head.starts_with("HTTP/1.1 409") && said.contains("it is gone"));
    }

    // Its address is given to a browser by a file nobody else can read.
    #[test]
    fn the_file_that_opens_it_is_its_persons_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = written("http://127.0.0.1:1/#key", dir.path()).unwrap();
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let says = std::fs::read_to_string(&file).unwrap();
        assert!(says.contains("url=http://127.0.0.1:1/#key"));
    }

    // The page's own script writes words as words: nothing a browser says is ever read as markup.
    #[test]
    fn nothing_a_page_says_is_read_as_markup() {
        for never in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ] {
            assert!(!SCRIPT.contains(never), "{never}");
        }
        assert!(!PAGE.contains("onclick") && !PAGE.contains("<script>"));
    }
}
