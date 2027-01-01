//! A page on this computer that takes one secret, a file's password or a provider's key, for an editor to open in
//! its person's browser: ACP carries no secret, and its elicitation by address is how it has one
//! asked for.
//!
//! It is served on the loopback alone, at an address nobody can guess, for as long as the
//! secret is waited for. The address opens one browser: the first that comes is given a word of
//! its own, in a cookie and in the page's form for one that keeps none, which every request after
//! it has to have, so that one read elsewhere, among the arguments of a running program, opens
//! nothing. Nobody else of this computer's is let in, by whose end of the connection it is. The page gives
//! nobody anything: it takes what is typed, and says whether it was right. Its form goes by itself when nobody
//! waits for it any more, and its port is held until then, so that nothing else there is sent what was meant for it. What is typed there reaches this adapter and the
//! host, and neither the editor nor a model.

use std::io::Read as _;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// The most a request to it is read of: a browser's headers and a password.
const MOST: usize = 32 * 1024;

/// How long one request is waited for.
const PATIENCE: Duration = Duration::from_secs(10);

/// The page.
#[derive(Debug)]
pub(crate) struct Page {
    listener: TcpListener,
    path: String,
    /// The word of the one browser that is let in.
    word: String,
    /// Whether one was.
    is_open: std::sync::atomic::AtomicBool,
    words: Words,
    /// When nobody waits for it any more.
    until: tokio::time::Instant,
}

/// What a page says.
#[derive(Debug, Clone)]
pub(crate) struct Words {
    /// What is asked for.
    label: String,
    /// What its button says.
    button: &'static str,
    /// Where what is typed goes, and where not.
    about: &'static str,
    /// What is said of one that was not right.
    wrong: &'static str,
    /// And of one that was.
    right: &'static str,
}

impl Words {
    /// For the password of the file `called` so.
    fn password_of(called: &str) -> Self {
        Self {
            label: format!("The password of {called}"),
            button: "Open it",
            about: "It goes to oath on this computer, which opens the file with it and keeps it \
                    nowhere. Neither your editor nor a model is given it.",
            wrong: "That is not its password.",
            right: "It is open. You may close this page and go back to your editor.",
        }
    }

    /// For the key `binding`, which `uses` it.
    pub(crate) fn key(binding: &str, uses: &str) -> Self {
        Self {
            label: format!("The API key {binding}, for {uses}"),
            button: "Keep it",
            about: "It goes to oath on this computer, which keeps it in your keyring, or in a file only \
                    you can read where there is none, and sends it to that provider alone. Neither your \
                    editor nor a model is given it.",
            wrong: "That could not be kept as a key. Look at what you copied.",
            right: "It is kept. You may close this page and go back to your editor.",
        }
    }
}

/// A password typed there, its page waiting to say what came of it.
#[derive(Debug)]
pub(crate) struct Typed {
    password: String,
    stream: TcpStream,
    right: &'static str,
}

impl Typed {
    /// It.
    pub(crate) fn password(&self) -> &str {
        &self.password
    }

    /// Say that it was the one.
    pub(crate) async fn right(self) {
        answer(self.stream, "200 OK", &format!("<p>{}</p>", self.right)).await;
    }

    /// Say `why` nothing came of it, which another would not put right.
    pub(crate) async fn nothing_came(self, why: &str) {
        answer(self.stream, "200 OK", &format!("<p>{}</p>", escaped(why))).await;
    }
}

impl Page {
    /// A page asking for the password of the file `called` so.
    pub(crate) async fn open(called: &str, lasts: Duration) -> std::io::Result<Self> {
        Self::asking(Words::password_of(called), lasts).await
    }

    /// A page that says `words`, for as long as it `lasts`.
    pub(crate) async fn asking(words: Words, lasts: Duration) -> std::io::Result<Self> {
        Ok(Self {
            until: tokio::time::Instant::now() + lasts,
            listener: TcpListener::bind(("127.0.0.1", 0)).await?,
            path: format!("/{}", guessed_by_nobody()?),
            word: guessed_by_nobody()?,
            is_open: std::sync::atomic::AtomicBool::new(false),
            words,
        })
    }

    /// Where it is.
    pub(crate) fn address(&self) -> std::io::Result<String> {
        Ok(format!(
            "http://{}{}",
            self.listener.local_addr()?,
            self.path
        ))
    }

    /// The next password typed there; `wrong`, the page of one that was not it, asks again.
    pub(crate) async fn typed(&self, wrong: Option<Typed>) -> std::io::Result<Typed> {
        if let Some(wrong) = wrong {
            self.asks(wrong.stream, "", true).await;
        }
        loop {
            let (mut stream, _) = self.listener.accept().await?;
            if !is_theirs(&stream) {
                answer(stream, "404 Not Found", "<p>There is nothing here.</p>").await;
                continue;
            }
            // One that says nothing holds nobody else up for long.
            let Ok(Some((head, body))) = tokio::time::timeout(PATIENCE, read(&mut stream)).await
            else {
                continue;
            };
            let mut line = head.lines().next().unwrap_or_default().split(' ');
            let has_the_word =
                head.lines()
                    .filter_map(|line| line.split_once(':'))
                    .any(|(name, value)| {
                        name.eq_ignore_ascii_case("cookie")
                            && value.split(';').any(|cookie| {
                                cookie
                                    .trim()
                                    .strip_prefix(COOKIE)
                                    .is_some_and(|word| word == self.word)
                            })
                    });
            match (line.next(), line.next()) {
                (Some("GET"), Some(path)) if path == self.path => {
                    use std::sync::atomic::Ordering::Relaxed;
                    if has_the_word || !self.is_open.load(Relaxed) {
                        let word = format!(
                            "set-cookie: {COOKIE}{}; Path={}; HttpOnly; SameSite=Strict\r\n",
                            self.word, self.path
                        );
                        // Open once it was given to somebody whole.
                        if self.asks(stream, &word, false).await {
                            self.is_open.store(true, Relaxed);
                        }
                    } else {
                        let said = "<p>This page is open already, and opens once. If it is not \
                                    yours, cancel the prompt in your editor and send it again.</p>";
                        answer(stream, "403 Forbidden", said).await;
                    }
                }
                (Some("POST"), Some(path))
                    if path == self.path
                        && (has_the_word
                            || field(&body, "word").as_deref() == Some(self.word.as_str())) =>
                {
                    match field(&body, "password") {
                        Some(password) => {
                            return Ok(Typed {
                                password,
                                stream,
                                right: self.words.right,
                            });
                        }
                        None => {
                            self.asks(stream, "", false).await;
                        }
                    }
                }
                _ => answer(stream, "404 Not Found", "<p>There is nothing here.</p>").await,
            }
        }
    }

    /// It is over, whatever came of it: whoever comes to it until its form has gone is told so, and its port is
    /// nobody else's meanwhile.
    pub(crate) fn ends(self) {
        tokio::spawn(async move {
            let says_so = async {
                while let Ok((stream, _)) = self.listener.accept().await {
                    let said = "<p>This page is over, and what you type in it goes nowhere. Go back to \
                                your editor.</p>";
                    answer(stream, "410 Gone", said).await;
                }
            };
            let _ = tokio::time::timeout_at(self.until, says_so).await;
        });
    }

    /// Answer with its form, `header` too, which goes by itself once nobody waits for it; whether it was sent whole.
    async fn asks(&self, stream: TcpStream, header: &str, wrong: bool) -> bool {
        let left = self.until - tokio::time::Instant::now();
        let header = format!("{header}refresh: {}; url=about:blank\r\n", left.as_secs());
        answer_with(stream, "200 OK", &header, &self.form(wrong)).await
    }

    fn form(&self, wrong: bool) -> String {
        let Words {
            label,
            button,
            about,
            ..
        } = &self.words;
        let wrong = if wrong {
            format!("<p>{}</p>", self.words.wrong)
        } else {
            String::new()
        };
        format!(
            "{wrong}<form method=\"post\" action=\"{}\"><p><label \
             for=\"password\">{}</label></p><p><input type=\"hidden\" name=\"word\" \
             value=\"{}\"><input id=\"password\" name=\"password\" type=\"password\" \
             autocomplete=\"off\" autofocus required> \
             <button>{button}</button></p></form><p>{about}</p>",
            self.path,
            escaped(label),
            self.word
        )
    }
}

/// Whether the one at the other end of `stream` is this process's own person: nobody else of this computer's is let
/// in, and neither is one it cannot be told of.
fn is_theirs(stream: &TcpStream) -> bool {
    let (Ok(theirs), Ok(ours)) = (stream.peer_addr(), stream.local_addr()) else {
        return false;
    };
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let status = read("/proc/self/status");
    let me = (status.lines())
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().next())
        .and_then(|id| id.parse::<u32>().ok());
    me.is_some() && oath_core::address::owner_in(&read("/proc/net/tcp"), theirs, ours) == me
}

/// The head of a request and its body, within bounds.
async fn read(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut all = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(ends) = all.windows(4).position(|four| four == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&all[..ends]).into_owned();
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map_or(Some(0), |(_, length)| length.trim().parse::<usize>().ok())?;
            if ends + 4 + length > MOST {
                return None;
            }
            if all.len() >= ends + 4 + length {
                return Some((head, all[ends + 4..ends + 4 + length].to_vec()));
            }
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 || all.len() + read > MOST {
            return None;
        }
        all.extend_from_slice(&chunk[..read]);
    }
}

/// What a form's `body` holds as `name`, where it holds anything.
fn field(body: &[u8], name: &str) -> Option<String> {
    let body = std::str::from_utf8(body).ok()?;
    let value = body
        .split('&')
        .find_map(|field| field.strip_prefix(name)?.strip_prefix('='))?;
    crate::giving::unescaped(&value.replace('+', " ")).filter(|typed| !typed.is_empty())
}

fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for letter in text.chars() {
        match letter {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            letter => out.push(letter),
        }
    }
    out
}

/// What the word of the browser that is let in is sent as.
const COOKIE: &str = "oath-page=";

/// Sixteen bytes from the operating system, as text.
fn guessed_by_nobody() -> std::io::Result<String> {
    let mut secret = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
    Ok(secret.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    }))
}

async fn answer(stream: TcpStream, status: &str, body: &str) {
    answer_with(stream, status, "", body).await;
}

/// The same, with a header of its own; whether it was sent whole.
async fn answer_with(mut stream: TcpStream, status: &str, header: &str, body: &str) -> bool {
    let page = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" \
         content=\"width=device-width\"><title>oath</title><style>body{{font:1rem/1.5 \
         system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;\
         color-scheme:light dark}}input,button{{font:inherit;padding:.3rem .6rem}}</style>{body}"
    );
    // Kept by no cache, framed by nobody, and running nothing.
    let said = format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\n\
         cache-control: no-store\r\nreferrer-policy: no-referrer\r\nx-content-type-options: \
         nosniff\r\ncontent-security-policy: default-src 'none'; style-src 'unsafe-inline'; \
         form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n{header}connection: \
         close\r\n\r\n",
        page.len()
    );
    let sent = tokio::time::timeout(PATIENCE, async {
        stream.write_all(said.as_bytes()).await?;
        stream.write_all(page.as_bytes()).await?;
        stream.shutdown().await
    });
    matches!(sent.await, Ok(Ok(())))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What a browser that has the word `word` is answered.
    pub(crate) async fn asked(address: &str, method: &str, word: &str, body: &str) -> String {
        let rest = address.strip_prefix("http://").unwrap();
        let (host, path) = rest.split_at(rest.find('/').unwrap());
        let mut stream = TcpStream::connect(host).await.unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nhost: {host}\r\ncookie: a=b; {COOKIE}{word}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut said = String::new();
        stream.read_to_string(&mut said).await.unwrap();
        said
    }

    /// Open the page at `address`, and give what was answered and the word that lets the browser
    /// in from there on.
    pub(crate) async fn opened(address: &str) -> (String, String) {
        let form = asked(address, "GET", "", "").await;
        let word = form.split(COOKIE).nth(1).unwrap_or_default();
        let word = word.split(';').next().unwrap().to_owned();
        (form, word)
    }

    // The page asks for one file's password at an address of its own, which opens one browser; says
    // when one is not it and asks again; and answers nothing anywhere else.
    #[tokio::test]
    async fn a_page_takes_a_password_and_asks_again_for_one_that_is_not_it() {
        let page = Page::open("a <b> & c.pdf", Duration::from_secs(60))
            .await
            .unwrap();
        let address = page.address().unwrap();
        assert!(address.starts_with("http://127.0.0.1:"));
        let person = tokio::spawn(async move {
            let (form, word) = opened(&address).await;
            assert!(asked(&address, "GET", &word, "").await.contains("<form"));
            for (method, body) in [("GET", ""), ("POST", "password=open+sesame%21")] {
                let other = asked(&address, method, "", body).await;
                assert!(
                    !other.contains("<form") && other.starts_with("HTTP/1.1 40"),
                    "{other}"
                );
            }
            let elsewhere = asked(&format!("{address}0"), "POST", &word, "password=x").await;
            let empty = asked(&address, "POST", &word, "password=").await;
            // One that keeps no cookie sends the word its form holds.
            assert!(
                form.contains(&format!("name=\"word\" value=\"{word}\"")),
                "{form}"
            );
            let without = format!("word={word}&password=guess");
            let wrong = asked(&address, "POST", "", &without).await;
            let right = asked(&address, "POST", &word, "password=open+sesame%21").await;
            (form, elsewhere, empty, wrong, right)
        });
        let first = page.typed(None).await.unwrap();
        assert_eq!(first.password(), "guess");
        let second = page.typed(Some(first)).await.unwrap();
        assert_eq!(second.password(), "open sesame!");
        second.right().await;
        let gone = page.address().unwrap();
        page.ends();
        let over = asked(&gone, "POST", "", "password=late").await;
        assert!(
            over.starts_with("HTTP/1.1 410") && !over.contains("<form"),
            "{over}"
        );
        let (form, elsewhere, empty, wrong, right) = person.await.unwrap();
        assert!(form.contains("a &lt;b&gt; &amp; c.pdf"), "{form}");
        assert!(
            form.contains("refresh: ") && form.contains("url=about:blank"),
            "{form}"
        );
        assert!(form.contains("type=\"password\"") && form.contains("cache-control: no-store"));
        assert!(elsewhere.starts_with("HTTP/1.1 404"), "{elsewhere}");
        assert!(empty.contains("<form") && !empty.contains("not its password"));
        assert!(wrong.contains("That is not its password."), "{wrong}");
        assert!(right.contains("It is open."), "{right}");
    }
}
