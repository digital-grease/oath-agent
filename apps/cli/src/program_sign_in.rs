//! `oath agents sign-in` and `sign-out`: a person's sign-in to an agent program.
//!
//! The person signs in to the program, in its own words, and never to this
//! host: it runs in its sandbox with the person at its other end. One known to
//! print lines and read them is shown in plain words, with nothing in them that
//! moves the cursor. Any other is given a terminal, as it would have if its
//! person ran it themselves, and draws on theirs while it signs them in; or,
//! where it sees to it itself, asks for a page in their browser, which each of
//! those may do too.

use std::io::{IsTerminal as _, Write as _};

use async_trait::async_trait;
use oath_core::program_agent::ProgramAgentConfig;
use oath_core::secret::Secret;
use oath_runtime::program_access::{
    InLines, Page, Person, ProgramAccess, SignInMethod, SignedOut, Talks, Zeroizing, known_link,
};
use tokio::sync::mpsc;

use crate::CliError;
use crate::accounts::Store;

/// This host's agent programs, as its person deals with them.
pub(crate) fn access() -> Result<ProgramAccess, CliError> {
    let here = std::path::Path::new(".");
    let config = crate::runtime_config(here, oath_runtime::ModelSource::Configured, &[])?;
    ProgramAccess::new(&config, oath_runtime::host_clock()).map_err(CliError::Runtime)
}

/// Every agent program configured, whether or not it is enabled.
pub(crate) fn every() -> Vec<(String, ProgramAgentConfig)> {
    oath_runtime::program_access::configured(&oath_runtime::extensions::ExtensionDirectories::host())
}

/// The one configured as `name`.
fn configured(name: &str) -> Result<ProgramAgentConfig, CliError> {
    let programs = every();
    if let Some((_, config)) = programs.iter().find(|(found, _)| found == name) {
        return Ok(config.clone());
    }
    let named: Vec<&str> = programs.iter().map(|(found, _)| found.as_str()).collect();
    Err(CliError::Usage(if named.is_empty() {
        "no agent program is configured: `oath agents add` sets one up".to_owned()
    } else {
        format!(
            "no agent program is configured as {name}; those that are: {}",
            named.join(", ")
        )
    }))
}

/// `oath agents sign-in`.
pub(crate) fn sign_in(
    name: &str,
    no_browser: bool,
    method: Option<&str>,
    store: Store,
) -> Result<(), CliError> {
    let config = configured(name)?;
    sign_in_as(name, &config, no_browser, method, store)
}

/// Sign the person in to the program `name`, configured as `config`.
pub(crate) fn sign_in_as(
    name: &str,
    config: &ProgramAgentConfig,
    no_browser: bool,
    method: Option<&str>,
    store: Store,
) -> Result<(), CliError> {
    let access = access()?;
    println!(
        "Signing in to {name}: {} runs in a sandbox and signs you in itself. What it keeps of \
         that is kept here for its runs, in {}, and is never read by oath or shown to an agent.",
        oath_runtime::program_agents::called(config),
        match store {
            Store::Keyring => "your keyring",
            Store::File => "a protected file of oath's state directory",
        }
    );
    let _ = std::io::stdout().flush();
    let mut typed = Typed::at_standard_input();
    let link = known_link(config);
    let signed = crate::block_on_multi(async {
        let ways = access.ways(name, config).await.map_err(CliError::Runtime)?;
        let by = chosen(name, ways, method, &mut typed).await?;
        let done = if by.as_ref().is_some_and(|by| by.terminal.is_none()) {
            let mut browser = AtTheirBrowser {
                typed,
                name,
                no_browser,
            };
            access
                .sign_in(name, config, store.place(), by.as_ref(), &mut browser)
                .await
        } else if link.is_some() {
            let mut person = AtThePrompt {
                typed,
                link: link.filter(|_| !no_browser),
            };
            let mut talks = InLines::of(&mut person);
            access
                .sign_in(name, config, store.place(), None, &mut talks)
                .await
        } else {
            let mut terminal = TheirTerminal::taken(typed, name, no_browser);
            access
                .sign_in(name, config, store.place(), by.as_ref(), &mut terminal)
                .await
        };
        done.map_err(CliError::Runtime)
    })?;
    println!(
        "Signed in to {name}{}.",
        signed
            .record
            .program_version
            .as_deref()
            .map(|version| format!(" ({version})"))
            .unwrap_or_default()
    );
    match signed.record.tokens {
        Some(oath_runtime::accounts::Place::File) => {
            println!("Its sign-in is in a protected file in the host's state directory.");
        }
        _ => println!("Its sign-in is in your keyring."),
    }
    if !signed.refused.is_empty() {
        println!(
            "It also asked for {}, which its configuration does not name, and signed in without.",
            signed.refused.join(", ")
        );
    }
    Ok(())
}

/// `oath agents sign-out`.
pub(crate) fn sign_out(name: &str) -> Result<(), CliError> {
    // One whose file is gone may still have a sign-in here to remove.
    let config = every()
        .into_iter()
        .find(|(found, _)| found == name)
        .map(|(_, config)| config);
    let access = access()?;
    let out = crate::block_on_multi(async {
        access
            .sign_out(name, config.as_ref())
            .await
            .map_err(CliError::Runtime)
    })?;
    match out {
        SignedOut::ByTheProgram => {
            println!("Signed out of {name}: it ended the sign-in, and it is forgotten here.");
        }
        SignedOut::HereAlone(why) => println!(
            "Signed out of {name} here. The program itself did not end the sign-in{}: end it on \
             its vendor's page of your devices or apps if you want it ended there too.",
            why.map(|why| format!(" ({why})")).unwrap_or_default()
        ),
        SignedOut::AlreadySignedOut => println!("{name} was not signed in."),
    }
    Ok(())
}

/// The way `name` is signed in to, among those it says it has: the one asked for,
/// the only one, or the one its person says. `None` for one that says none.
async fn chosen(
    name: &str,
    mut ways: Vec<SignInMethod>,
    method: Option<&str>,
    typed: &mut Typed,
) -> Result<Option<SignInMethod>, CliError> {
    let shown = |way: &SignInMethod| {
        format!(
            "{} ({}{})",
            oath_core::text::reveal(&way.id),
            oath_core::text::reveal(&way.name),
            if way.terminal.is_some() {
                ", at this terminal"
            } else {
                ""
            }
        )
    };
    let named = |ways: &[SignInMethod]| ways.iter().map(shown).collect::<Vec<_>>().join(", ");
    if let Some(method) = method {
        return match ways.iter().position(|way| way.id == method) {
            Some(at) => Ok(Some(ways.swap_remove(at))),
            None if ways.is_empty() => Err(CliError::Usage(format!(
                "{name} says no ways to choose from: it is signed in to in one"
            ))),
            None => Err(CliError::Usage(format!(
                "{name} does not sign in by {method}; it does by {}",
                named(&ways)
            ))),
        };
    }
    if ways.len() < 2 {
        return Ok(ways.pop());
    }
    if !std::io::stdin().is_terminal() {
        // Nobody to choose: at a terminal, as they would sign in to it
        // themselves, where it can be.
        return match ways.iter().position(|way| way.terminal.is_some()) {
            Some(at) => Ok(Some(ways.swap_remove(at))),
            None => Err(CliError::Usage(format!(
                "{name} signs in by {}: say which with --method",
                named(&ways)
            ))),
        };
    }
    println!("It signs you in by any of these:");
    for (at, way) in ways.iter().enumerate() {
        println!("  {}. {}", at + 1, shown(way));
    }
    loop {
        print!("Which, 1 to {}? ", ways.len());
        let _ = std::io::stdout().flush();
        let Some(said) = typed.line().await else {
            return Err(CliError::Usage("nobody said which".to_owned()));
        };
        let said = String::from_utf8_lossy(&said).trim().to_owned();
        let at = said
            .parse::<usize>()
            .ok()
            .and_then(|at| at.checked_sub(1))
            .filter(|at| *at < ways.len())
            .or_else(|| ways.iter().position(|way| way.id == said));
        if let Some(at) = at {
            return Ok(Some(ways.swap_remove(at)));
        }
    }
}

/// Put `page`, which the program `name` asks for, to its person: shown whole, and
/// opened in their browser at their word. A page may act as whoever the browser
/// is signed in as, so none opens without it.
async fn put_to_them(
    name: &str,
    page: &Page,
    no_browser: bool,
    typed: &mut Typed,
    by_key: bool,
) -> bool {
    // At a terminal lent to the program it may have left anything on: hidden
    // words, another set of characters, a screen within the screen. All of it is
    // put off, so that this is read as it is written.
    let plain = if by_key {
        "\x1b[?1049l\x1b[r\x1b(B\x0f\x1b[0m\x1b[?25h"
    } else {
        ""
    };
    let mut said = format!(
        "{plain}\r\n{name} asks for a page at {} in your browser:\r\n\r\n  {}\r\n\r\n",
        page.site, page.address
    );
    if !page.comes_back.is_empty() {
        if !page.taken.is_empty() {
            let taken: Vec<String> = page.taken.iter().map(u16::to_string).collect();
            said.push_str(&format!(
                "Another program on this machine has port {}, which the page may end at. ",
                taken.join(" and ")
            ));
        }
        let ports: Vec<String> = page.comes_back.iter().map(u16::to_string).collect();
        said.push_str(&format!(
            "It ends at an address of this machine, http://localhost:{}, which reaches {name} until \
             you are signed in. If that address does not open, copy it here whole.\r\n",
            ports.join(" or http://localhost:")
        ));
    }
    if no_browser {
        print!("{said}");
        let _ = std::io::stdout().flush();
        return true;
    }
    // A key someone is told to press for the program is no answer to this.
    let how = if by_key { "[y to open it]" } else { "[Y/n]" };
    print!("{said}Open it in your browser? {how} ");
    let _ = std::io::stdout().flush();
    // At a terminal lent to the program a key is an answer; elsewhere, a line.
    let answer = if by_key {
        typed.piece().await
    } else {
        typed.line().await
    };
    let opens = answer.as_deref().is_some_and(|answer| {
        matches!(answer.first(), Some(b'y' | b'Y'))
            || (!by_key && matches!(answer.first(), Some(b'\r' | b'\n')))
    });
    print!("\r\n");
    let _ = std::io::stdout().flush();
    if opens {
        crate::mcp_accounts::open_in_browser(&page.address);
    }
    // Nobody there to ask has still been shown it.
    opens || answer.is_none()
}

/// The person, where the program sees to signing them in itself and asks only for
/// a page.
struct AtTheirBrowser<'a> {
    typed: Typed,
    name: &'a str,
    no_browser: bool,
}

#[async_trait]
impl Talks for AtTheirBrowser<'_> {
    async fn hears(&mut self, _printed: &[u8]) {}

    async fn says(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.typed.line().await
    }

    async fn opens(&mut self, page: &Page) -> bool {
        put_to_them(self.name, page, self.no_browser, &mut self.typed, false).await
    }

    async fn told(&mut self, words: &str) {
        println!("{words}");
    }
}

/// How much is read at once.
const READ: usize = 1024;

/// The longest paste held back until it has all arrived. **Provisional**: an
/// address a sign-in ends at is one or two thousand characters.
const MAX_PASTE: usize = 32 * 1024;

/// How long the rest of a paste whose end is marked is waited for.
const PASTE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long the rest of what filled a read is waited for.
const MOMENT: std::time::Duration = std::time::Duration::from_millis(50);

/// What is typed at standard input, read on a thread of its own, which the
/// command's end takes with it.
struct Typed {
    from: mpsc::UnboundedReceiver<Zeroizing<Vec<u8>>>,
    /// What has arrived and is not read yet: more than a line may at once.
    held: Zeroizing<Vec<u8>>,
}

impl Typed {
    fn at_standard_input() -> Self {
        let (to, from) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            use std::io::Read as _;
            let mut piece = Zeroizing::new([0u8; READ]);
            while let Ok(read) = std::io::stdin().lock().read(piece.as_mut()) {
                if read == 0 || to.send(Zeroizing::new(piece[..read].to_vec())).is_err() {
                    break;
                }
            }
        });
        Self {
            from,
            held: Zeroizing::default(),
        }
    }

    /// The next of it, as it arrived; `None` once there will be no more. What is
    /// pasted is one piece however it arrives: a terminal that marks a paste is
    /// waited for until its end, and of one that does not, what follows a full
    /// read within a moment is the same paste. Loses nothing to being dropped
    /// unfinished.
    async fn piece(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        const PASTED: &[u8] = b"\x1b[200~";
        const ENDED: &[u8] = b"\x1b[201~";
        loop {
            let held = self.held.as_slice();
            let unfinished = held.starts_with(PASTED)
                && held.len() < MAX_PASTE
                && !held.windows(ENDED.len()).any(|at| at == ENDED);
            let more = if held.is_empty() {
                self.from.recv().await
            } else if unfinished {
                tokio::time::timeout(PASTE_WAIT, self.from.recv())
                    .await
                    .ok()
                    .flatten()
            } else if held.len().is_multiple_of(READ) && held.len() < MAX_PASTE {
                tokio::time::timeout(MOMENT, self.from.recv())
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            match more {
                Some(piece) => self.held.extend_from_slice(&piece),
                None if self.held.is_empty() => return None,
                None => return Some(std::mem::take(&mut self.held)),
            }
        }
    }

    /// The next line of it, its end with it, but for a last one that has none.
    /// Loses nothing to being dropped unfinished.
    async fn line(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        loop {
            if let Some(end) = self.held.iter().position(|byte| *byte == b'\n') {
                let rest = Zeroizing::new(self.held.split_off(end + 1));
                return Some(std::mem::replace(&mut self.held, rest));
            }
            match self.from.recv().await {
                Some(piece) => self.held.extend_from_slice(&piece),
                None if self.held.is_empty() => return None,
                None => return Some(std::mem::take(&mut self.held)),
            }
        }
    }
}

/// The person, where the program prints lines and reads them.
struct AtThePrompt {
    typed: Typed,
    /// What begins the link opened for them, until it is.
    link: Option<&'static str>,
}

#[async_trait]
impl Person for AtThePrompt {
    async fn show(&mut self, said: &str) {
        print!("{said}");
        let _ = std::io::stdout().flush();
        // Its vendor's own page and no other address it prints.
        let link = self.link.and_then(|begins| {
            said.split_whitespace()
                .find(|word| word.starts_with(begins))
        });
        if let Some(link) = link {
            self.link = None;
            crate::mcp_accounts::open_in_browser(link);
        }
    }

    async fn line(&mut self) -> Option<Secret> {
        let line = self.typed.line().await?;
        let line = String::from_utf8_lossy(&line);
        Some(Secret::new(line.trim_end_matches(['\n', '\r']).to_owned()))
    }
}

/// The person's own terminal, lent to a program that signs them in as it draws:
/// every key goes to it, and all it draws is drawn. Theirs again when this is
/// let go.
struct TheirTerminal<'a> {
    typed: Typed,
    was: Option<rustix::termios::Termios>,
    name: &'a str,
    no_browser: bool,
}

impl<'a> TheirTerminal<'a> {
    fn taken(typed: Typed, name: &'a str, no_browser: bool) -> Self {
        use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};
        let stdin = std::io::stdin();
        let was = stdin
            .is_terminal()
            .then(|| tcgetattr(&stdin).ok())
            .flatten();
        if let Some(was) = &was {
            let mut raw = was.clone();
            raw.make_raw();
            let _ = tcsetattr(&stdin, OptionalActions::Now, &raw);
        }
        Self {
            typed,
            was,
            name,
            no_browser,
        }
    }
}

impl Drop for TheirTerminal<'_> {
    fn drop(&mut self) {
        use rustix::termios::{OptionalActions, tcsetattr};
        if let Some(was) = &self.was {
            let _ = tcsetattr(std::io::stdin(), OptionalActions::Now, was);
            // What it drew may have left the cursor hidden or colours on.
            print!("\x1b[0m\x1b[?25h\r\n");
            let _ = std::io::stdout().flush();
        }
    }
}

#[async_trait]
impl Talks for TheirTerminal<'_> {
    async fn hears(&mut self, printed: &[u8]) {
        let mut out = std::io::stdout();
        let _ = out.write_all(printed);
        let _ = out.flush();
    }

    async fn says(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.typed.piece().await
    }

    async fn opens(&mut self, page: &Page) -> bool {
        put_to_them(
            self.name,
            page,
            self.no_browser,
            &mut self.typed,
            self.was.is_some(),
        )
        .await
    }

    async fn told(&mut self, words: &str) {
        print!("\r\n{words}\r\n");
        let _ = std::io::stdout().flush();
    }

    fn size(&self) -> (u16, u16) {
        rustix::termios::tcgetwinsize(std::io::stdout())
            .ok()
            .filter(|size| size.ws_row > 0 && size.ws_col > 0)
            .map_or((24, 80), |size| (size.ws_row, size.ws_col))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(pieces: &[&[u8]]) -> Typed {
        let (to, from) = mpsc::unbounded_channel();
        for piece in pieces {
            to.send(Zeroizing::new(piece.to_vec())).unwrap();
        }
        // Kept open, as a terminal is.
        std::mem::forget(to);
        Typed {
            from,
            held: Zeroizing::default(),
        }
    }

    // An address a page ended at is longer than one read holds, and is judged
    // whole or not at all: a paste is one piece, marked by the terminal or not,
    // and what is typed after it is another.
    #[tokio::test]
    async fn a_paste_is_one_piece_however_it_arrives() {
        let full = [b'a'; READ];
        for (pieces, whole) in [
            (
                vec![&b"\x1b[200~http://"[..], b"localhost:1/", b"cb\x1b[201~"],
                b"\x1b[200~http://localhost:1/cb\x1b[201~".to_vec(),
            ),
            (
                vec![&full[..], &full[..], b"b"],
                [&full[..], &full[..], b"b"].concat(),
            ),
            (vec![&b"y"[..], b"n"], b"y".to_vec()),
        ] {
            assert_eq!(*typed(&pieces).piece().await.unwrap(), whole);
        }
    }

    // Two lines that arrive at once are two answers.
    #[tokio::test]
    async fn lines_that_arrive_together_are_answers_of_their_own() {
        let mut typed = typed(&[b"y\nth", b"e code\n"]);
        assert_eq!(*typed.line().await.unwrap(), b"y\n");
        assert_eq!(*typed.line().await.unwrap(), b"the code\n");
    }
}
