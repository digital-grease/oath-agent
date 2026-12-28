//! A page a program opens in its person's browser to sign them in, and what the
//! browser brings back to it.
//!
//! Many programs sign a person in so: they open their vendor's page, and the
//! vendor sends the browser on to an address of this machine's own loopback,
//! where the program listens for it. A program in a sandbox has no browser to
//! open and listens at a loopback of its own, so it is given both:
//!
//! - **A browser.** What such a program starts to open a page is, in its
//!   sandbox, the installed binary's hidden subcommand ([`SUBCOMMAND`]), found
//!   by the names a browser is opened by. It passes the address to the host,
//!   which puts it to the person, whose browser it is.
//! - **A way back.** Once they have said yes to a page, the host listens where
//!   the page comes back to, on this machine's loopback alone, and passes what
//!   comes there to the program through the same subcommand. A browser on
//!   another machine cannot reach it, so the address it ended at can be given
//!   by the person in words instead, and is asked for in the sandbox.
//!
//! Only for a sign-in its person started and only until it ends. The person's
//! browser is signed in to much and a page may be made to act there, so no page
//! is opened that they did not say yes to, and none but `https`, or one of the
//! program's own.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{BufRead as _, Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinSet;

use super::tools_link::{SOCKET_TARGET, pass};

/// The installed binary's hidden subcommand that runs it.
pub const SUBCOMMAND: &str = "__program-browser";

/// What it is given in place of an address, to pass on what comes back, as the
/// step that starts such a run does.
const WAITS: &str = "--wait";

/// The longest address taken. **Provisional**: a sign-in's is one or two
/// thousand characters.
const MAX_ADDRESS_BYTES: usize = 16 * 1024;

/// The most ports a page may come back to. **Provisional**: one is usual, and
/// some programs listen at two.
const MAX_PORTS: usize = 2;

/// The least port a program may be heard from at: below it are the system's.
const LEAST_PORT: u16 = 1024;

/// How long what is asked for the person of the program's own page may take to
/// come. **Provisional**: it exchanges a code with its vendor meanwhile.
const FETCH_WAIT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// In the program's sandbox
// ---------------------------------------------------------------------------

/// Open the page named among `arguments`, or pass on what a browser brings
/// back, and return the status to exit with: `0` for a page the person was
/// shown.
#[must_use]
pub fn run(arguments: &[OsString]) -> i32 {
    let said = |why: &str| {
        let _ = writeln!(std::io::stderr(), "no page was opened: {why}");
        1
    };
    if arguments == [WAITS] {
        return brings_back();
    }
    let page = arguments
        .iter()
        .filter_map(|word| word.to_str())
        .find(|word| word.starts_with("https://") || word.starts_with("http://"));
    let Some(page) = page else {
        return said("no address of one was given");
    };
    if page.len() > MAX_ADDRESS_BYTES || page.chars().any(char::is_control) {
        return said("its address is not one");
    }
    let asked = || -> std::io::Result<bool> {
        let mut host = std::os::unix::net::UnixStream::connect(SOCKET_TARGET)?;
        let ports: Vec<String> = listening().iter().map(u16::to_string).collect();
        writeln!(host, "open {}, {page}", ports.join(","))?;
        // Answered once the person has.
        let mut answer = [0u8; 1];
        host.read_exact(&mut answer)?;
        Ok(answer == *b"+")
    };
    match asked() {
        Ok(true) => 0,
        Ok(false) => said("the person did not want it opened"),
        Err(error) => said(&format!("the host could not be asked: {error}")),
    }
}

/// Pass what the host was brought to the port it says, and what is answered
/// there back, for as long as the host listens.
fn brings_back() -> i32 {
    loop {
        let waited = || -> std::io::Result<Option<(std::os::unix::net::UnixStream, u16)>> {
            let mut host = std::os::unix::net::UnixStream::connect(SOCKET_TARGET)?;
            host.write_all(b"wait\n")?;
            let mut line = String::new();
            // One byte at a time, since what follows it is the browser's.
            std::io::BufReader::with_capacity(1, &host)
                .take(8)
                .read_line(&mut line)?;
            Ok(line.trim_end().parse().ok().map(|port| (host, port)))
        };
        let Ok(Some((host, port))) = waited() else {
            return 0;
        };
        std::thread::spawn(move || {
            let addresses = [
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            ];
            let program = std::net::TcpStream::connect(&addresses[..])?;
            let (mut from_host, mut to_host) = (host.try_clone()?, host);
            let (mut to_program, mut from_program) = (program.try_clone()?, program);
            std::thread::spawn(move || {
                let _ = pass(&mut from_host, &mut to_program);
                let _ = to_program.shutdown(std::net::Shutdown::Write);
            });
            let _ = pass(&mut from_program, &mut to_host);
            to_host.shutdown(std::net::Shutdown::Both)
        });
    }
}

/// The ports something in this sandbox listens at, but for the way out's.
fn listening() -> Vec<u16> {
    let mut out = BTreeSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        out.extend(listened(
            &std::fs::read_to_string(table).unwrap_or_default(),
        ));
    }
    out.remove(&crate::egress::PROXY_PORT);
    out.into_iter().take(MAX_PORTS).collect()
}

/// The ports listened at that a table of the system's connections names.
fn listened(table: &str) -> Vec<u16> {
    const LISTENS: &str = "0A";
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let (local, state) = (fields.next()?, fields.nth(1)?);
            let port = u16::from_str_radix(local.rsplit_once(':')?.1, 16).ok()?;
            (state == LISTENS && port != 0).then_some(port)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The host's side
// ---------------------------------------------------------------------------

/// A page a program asks its person's browser for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Its address, with nothing in it but what an address is written in.
    pub address: String,
    /// The site it is at.
    pub site: String,
    /// The ports of this machine's loopback the browser may be sent on to, which
    /// reach the program once the page is opened: none for a page the program
    /// does not hear back from by.
    pub comes_back: Vec<u16>,
    /// Those of them something else on this machine has, so that a browser here
    /// does not reach the program there.
    pub taken: Vec<u16>,
    /// Whether it is the program's own page, at one of those ports.
    own: bool,
}

/// One asked for, and where the program is told whether it was opened.
struct Asked {
    page: Page,
    answer: oneshot::Sender<bool>,
}

/// The host's end of it, for one run.
pub(super) struct Door {
    asked: mpsc::Receiver<Asked>,
    /// The program's side of what is brought back, each a connection waiting to
    /// be told a port.
    waiting: Arc<Mutex<mpsc::Receiver<UnixStream>>>,
    ports: BTreeSet<u16>,
    /// Everything it does beside, ended with it.
    tasks: JoinSet<()>,
}

impl std::fmt::Debug for Door {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Door").finish_non_exhaustive()
    }
}

impl Door {
    /// Hearing what comes to `listener`, which the run's sandbox is shown.
    pub(super) fn at(listener: UnixListener) -> Self {
        let (to_asked, asked) = mpsc::channel(4);
        let (to_waiting, waiting) = mpsc::channel(4);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut heard = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                heard.spawn(hears(stream, to_asked.clone(), to_waiting.clone()));
                while heard.try_join_next().is_some() {}
            }
        });
        Self {
            asked,
            waiting: Arc::new(Mutex::new(waiting)),
            ports: BTreeSet::new(),
            tasks,
        }
    }

    /// The next page asked for, and how to answer it. Loses nothing to being
    /// dropped unfinished.
    pub(super) async fn asked(&mut self) -> (Page, oneshot::Sender<bool>) {
        match self.asked.recv().await {
            Some(Asked { page, answer }) => (page, answer),
            None => std::future::pending().await,
        }
    }

    /// Hold the ports `page` comes back to, for its person to be asked about it:
    /// each is either this host's from here on or said in it to be taken, and
    /// nothing that connects to one is heard before they say yes
    /// ([`Door::opened`]). `None` for a page that cannot be asked for: the
    /// program's own, at a port another program has, which is that program's.
    pub(super) fn holds(&self, page: &mut Page) -> Option<Held> {
        let mut held = Held(Vec::new());
        for port in &page.comes_back {
            if self.ports.contains(port) {
                continue;
            }
            match bound(*port) {
                Some(listeners) => held.0.push((*port, listeners)),
                None => page.taken.push(*port),
            }
        }
        (!page.own || page.taken.is_empty()).then_some(held)
    }

    /// Its person said yes to `page`: what comes to the ports in `held` is the
    /// program's from here on, and so is an address given for one of them, taken
    /// or not. They are let go of where they said no.
    pub(super) fn opened(&mut self, page: &Page, held: Held) {
        for (port, listeners) in held.0 {
            for listener in listeners {
                if let Ok(listener) = TcpListener::from_std(listener) {
                    self.tasks
                        .spawn(passes(listener, port, Arc::clone(&self.waiting)));
                }
            }
        }
        self.ports.extend(&page.comes_back);
    }

    /// What `said` is, if it is an address a page came back to: asked for in the
    /// sandbox, and no word for the program itself.
    pub(super) fn comes_back(&self, said: &[u8]) -> Option<ComesBack> {
        ComesBack::read(said).filter(|back| self.ports.contains(&back.port))
    }

    /// Ask the program for `back`, as the browser that was sent there would,
    /// until it starts to answer.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped it, or that it did not answer in time.
    pub(super) async fn brings(&mut self, back: &ComesBack) -> std::io::Result<()> {
        let brought = async {
            let mut program = next_waiting(&self.waiting).await?;
            let asks = format!(
                "{}\nGET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/html,*/*\r\nConnection: close\r\n\r\n",
                back.port, back.path, back.host
            );
            program.write_all(asks.as_bytes()).await?;
            if program.read(&mut [0u8; 512]).await? == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
            Ok(program)
        };
        let mut answering = tokio::time::timeout(FETCH_WAIT, brought)
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        // The rest is read to its end, so that it is not cut off as it writes.
        self.tasks.spawn(async move {
            let _ = tokio::io::copy(&mut answering, &mut tokio::io::sink()).await;
        });
        Ok(())
    }
}

/// The ports held for one page until its person answers. Dropped, they are let
/// go of.
pub(super) struct Held(Vec<(u16, Vec<std::net::TcpListener>)>);

/// `port` of this machine's loopback, held: by both of its addresses, or by the
/// one there is where the machine has no other. `None` where another program has
/// either: a browser may try that one first, and what it carries is a sign-in's.
fn bound(port: u16) -> Option<Vec<std::net::TcpListener>> {
    let mut out = Vec::new();
    for at in [
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
    ] {
        let listener = std::net::TcpListener::bind(at)
            .and_then(|listener| listener.set_nonblocking(true).map(|()| listener));
        match listener {
            Ok(listener) => out.push(listener),
            // Only where the machine has no such address is it nobody's.
            Err(error)
                if at.is_ipv6()
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                    ) => {}
            Err(error)
                if at.is_ipv6()
                    && error.raw_os_error()
                        == Some(rustix::io::Errno::AFNOSUPPORT.raw_os_error()) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

/// Take what one connection from the sandbox says it is for.
async fn hears(stream: UnixStream, asked: mpsc::Sender<Asked>, waiting: mpsc::Sender<UnixStream>) {
    let mut stream = tokio::io::BufReader::new(stream);
    let mut line = String::new();
    let room = MAX_ADDRESS_BYTES as u64 + 128;
    if (&mut stream).take(room).read_line(&mut line).await.is_err() {
        return;
    }
    let line = line.trim_end_matches('\n');
    if line == "wait" {
        // It says nothing more until it is told a port, so nothing of its is
        // in the reader.
        let _ = waiting.send(stream.into_inner()).await;
        return;
    }
    let opened = async {
        let (ports, address) = line.strip_prefix("open ")?.split_once(", ")?;
        let ports: Vec<u16> = ports.split(',').filter_map(|p| p.parse().ok()).collect();
        let page = Page::read(address, &ports)?;
        let (answer, answered) = oneshot::channel();
        asked.send(Asked { page, answer }).await.ok()?;
        answered.await.ok()
    }
    .await
    .unwrap_or(false);
    let _ = stream.write_all(if opened { b"+" } else { b"-" }).await;
}

/// The next of the sandbox's connections that wait for something to pass on.
async fn next_waiting(waiting: &Mutex<mpsc::Receiver<UnixStream>>) -> std::io::Result<UnixStream> {
    let ended = || std::io::Error::from(std::io::ErrorKind::NotConnected);
    waiting.lock().await.recv().await.ok_or_else(ended)
}

/// Pass whatever connects to `listener` to the program's own `port`.
async fn passes(listener: TcpListener, port: u16, waiting: Arc<Mutex<mpsc::Receiver<UnixStream>>>) {
    let mut passing = JoinSet::new();
    while let Ok((mut browser, _)) = listener.accept().await {
        let waiting = Arc::clone(&waiting);
        passing.spawn(async move {
            let Ok(mut program) = next_waiting(&waiting).await else {
                return;
            };
            if program
                .write_all(format!("{port}\n").as_bytes())
                .await
                .is_ok()
            {
                let _ = tokio::io::copy_bidirectional(&mut browser, &mut program).await;
            }
        });
        while passing.try_join_next().is_some() {}
    }
}

impl Page {
    /// The page at `address`, asked for by a program that listens at `ports` of
    /// its own loopback; `None` for one no browser is sent to: neither `https`
    /// nor a page of the program's own.
    #[must_use]
    pub fn read(address: &str, ports: &[u16]) -> Option<Self> {
        let plain = address.len() <= MAX_ADDRESS_BYTES
            && address.bytes().all(|byte| byte.is_ascii_graphic());
        let parsed: hyper::Uri = plain.then(|| address.parse().ok()).flatten()?;
        let authority = parsed.authority()?;
        // A name before the site's is read as the site's by whoever glances.
        if authority.as_str().contains('@') || authority.host().is_empty() {
            return None;
        }
        let own = ComesBack::read(address.as_bytes());
        match parsed.scheme_str() {
            Some("https") => {}
            Some("http") if own.as_ref().is_some_and(|own| ports.contains(&own.port)) => {}
            _ => return None,
        }
        // Where a vendor is told to send the browser on to, by whatever name;
        // and what the program listens at only where nothing says.
        let mut comes_back: BTreeSet<u16> = parsed
            .query()
            .into_iter()
            .flat_map(|query| query.split('&'))
            .filter_map(|pair| ComesBack::read(&decoded(pair.split_once('=')?.1)))
            .map(|back| back.port)
            .chain(own.as_ref().map(|own| own.port))
            .collect();
        if comes_back.is_empty() {
            comes_back.extend(ports.iter().filter(|port| **port >= LEAST_PORT));
        }
        Some(Self {
            address: address.to_owned(),
            site: authority.host().to_owned(),
            comes_back: comes_back.into_iter().take(MAX_PORTS).collect(),
            taken: Vec::new(),
            own: own.is_some(),
        })
    }
}

/// An address at this machine's own loopback, as a browser ends at one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComesBack {
    /// The port.
    pub port: u16,
    host: String,
    path: String,
}

impl ComesBack {
    /// `said` as one; `None` for anything else.
    #[must_use]
    pub fn read(said: &[u8]) -> Option<Self> {
        let said = std::str::from_utf8(said).ok()?.trim();
        // What a paste may be wrapped in by a terminal.
        let said = said.strip_prefix("\x1b[200~").unwrap_or(said);
        let said = said.strip_suffix("\x1b[201~").unwrap_or(said);
        if said.len() > MAX_ADDRESS_BYTES || !said.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let parsed: hyper::Uri = said.parse().ok()?;
        let authority = parsed.authority()?;
        let loopback = matches!(authority.host(), "localhost" | "127.0.0.1" | "[::1]");
        if parsed.scheme_str() != Some("http") || !loopback {
            return None;
        }
        let port = authority.port_u16().filter(|port| *port >= LEAST_PORT)?;
        Some(Self {
            port,
            host: format!("{}:{port}", authority.host()),
            path: parsed
                .path_and_query()
                .map_or("/", hyper::http::uri::PathAndQuery::as_str)
                .to_owned(),
        })
    }
}

/// A value of an address's query, as it was before it was written there.
fn decoded(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        let escaped = || {
            let mut ahead = bytes.clone();
            let digits = [ahead.next()?, ahead.next()?];
            let digits = std::str::from_utf8(&digits).ok()?;
            u8::from_str_radix(digits, 16).ok()
        };
        match byte {
            b'%' => match escaped() {
                Some(byte) => {
                    out.push(byte);
                    bytes.nth(1);
                }
                None => out.push(byte),
            },
            b'+' => out.push(b' '),
            _ => out.push(byte),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // What the browser may be sent on to is read from the address by what a
    // value is and not by its name, and whatever the program listens at counts.
    #[test]
    fn where_a_page_comes_back_to_is_read_from_its_address() {
        let page = Page::read(
            "https://auth.vendor.test/authorize?client=1&\
             redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback&state=a%2Bb",
            &[],
        )
        .unwrap();
        assert_eq!(page.site, "auth.vendor.test");
        assert_eq!(page.comes_back, [1455]);
        let page = Page::read("https://vendor.test/cli?go=127.0.0.1", &[4100]).unwrap();
        assert_eq!(page.comes_back, [4100]);
        let page = Page::read("https://vendor.test/device", &[]).unwrap();
        assert!(page.comes_back.is_empty());
        let own = Page::read("http://localhost:4100/start", &[4100]).unwrap();
        assert_eq!(own.comes_back, [4100]);
    }

    // The person's browser is sent to nothing that is not a page of the web or
    // the program's own: no file, no other program's address, none of what else
    // listens on their machine, and no site hidden behind a name.
    #[test]
    fn a_page_that_is_neither_the_webs_nor_the_programs_is_not_opened() {
        for address in [
            "file:///etc/passwd",
            "vscode://open?x=1",
            "http://vendor.test/plain",
            "http://localhost:8080/admin",
            "https://vendor.test@evil.test/",
            "https://vendor.test/\u{202e}txt",
            "https://vendor.test/a b",
            "https:///nowhere",
            "javascript:alert(1)",
        ] {
            assert_eq!(Page::read(address, &[4100]), None, "{address}");
        }
    }

    #[test]
    fn an_address_a_page_ended_at_is_told_from_other_words() {
        let back = ComesBack::read(b"http://localhost:1455/cb?code=a%20b&state=1\r").unwrap();
        assert_eq!((back.port, back.host.as_str()), (1455, "localhost:1455"));
        assert_eq!(back.path, "/cb?code=a%20b&state=1");
        assert!(ComesBack::read(b"\x1b[200~http://127.0.0.1:1455/cb?code=1\x1b[201~").is_some());
        for other in [
            "a code",
            "https://localhost:1455/cb",
            "http://vendor.test:1455/cb",
            "http://localhost/cb",
            "http://localhost:80/cb",
        ] {
            assert_eq!(ComesBack::read(other.as_bytes()), None, "{other}");
        }
    }

    #[test]
    fn what_a_sandbox_listens_at_is_read_from_the_systems_table() {
        let table = "  sl  local_address rem_address   st tx_queue\n   \
                     0: 0100007F:05AF 00000000:0000 0A 00000000:00000000 00:00000000\n   \
                     1: 0100007F:C350 0100007F:05AF 01 00000000:00000000 00:00000000\n";
        assert_eq!(listened(table), [1455]);
    }

    // A browser may try either address of a port first, and what it carries there is
    // a sign-in's: a port another program has by one of them is not the program's.
    #[test]
    fn a_port_another_program_has_by_either_address_is_not_taken() {
        for at in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ] {
            // A machine without the other address has nothing there to take.
            let Ok(theirs) = std::net::TcpListener::bind(at) else {
                assert!(at.is_ipv6());
                continue;
            };
            assert!(bound(theirs.local_addr().unwrap().port()).is_none(), "{at}");
        }
    }

    // What a page is told to come back to is a few ports, none of them the
    // system's, however many it names.
    #[test]
    fn a_page_comes_back_to_a_few_ports_and_never_to_one_of_the_systems() {
        let many: String = (0..100)
            .map(|n| format!("&back=http%3A%2F%2Flocalhost%3A{}%2F", 2000 + n))
            .collect();
        let page = Page::read(&format!("https://vendor.test/in?a=1{many}"), &[]).unwrap();
        assert_eq!(page.comes_back.len(), MAX_PORTS);
        let page = Page::read("https://vendor.test/in?back=http://localhost:80/", &[22]).unwrap();
        assert!(page.comes_back.is_empty(), "{page:?}");
    }
}
