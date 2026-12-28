//! `oath agents sign-in` and `sign-out`: a person's sign-in to an agent program.
//!
//! The person signs in to the program, in its own words, and never to this
//! host: it runs in its sandbox with the person at its other end. One known to
//! print lines and read them is shown in plain words, with nothing in them that
//! moves the cursor. Any other is given a terminal, as it would have if its
//! person ran it themselves, and draws on theirs while it signs them in.

use std::io::{IsTerminal as _, Write as _};

use async_trait::async_trait;
use oath_core::program_agent::ProgramAgentConfig;
use oath_core::secret::Secret;
use oath_runtime::program_access::{
    InLines, Person, ProgramAccess, SignedOut, Talks, Zeroizing, known_link,
};
use tokio::sync::mpsc;

use crate::accounts::Store;
use crate::{Cli, CliError};

/// This host's agent programs, as its person deals with them.
pub(crate) fn access(cli: &Cli) -> Result<ProgramAccess, CliError> {
    let _ = cli;
    let here = std::path::Path::new(".");
    let config = crate::runtime_config(here, oath_runtime::ModelSource::Configured, &[])?;
    ProgramAccess::new(&config, oath_runtime::host_clock()).map_err(CliError::Runtime)
}

/// The program configured as `name`, whether or not it is enabled.
pub(crate) fn configured(cli: &Cli, name: &str) -> Result<ProgramAgentConfig, CliError> {
    let host = crate::local_extensions(cli)?;
    let programs = host.program_agents();
    if let Some((_, config)) = programs.iter().find(|(found, _)| found == name) {
        return Ok(config.clone());
    }
    let named: Vec<&str> = programs.iter().map(|(found, _)| found.as_str()).collect();
    Err(CliError::Usage(if named.is_empty() {
        format!(
            "no agent program is configured: `oath setup` offers to, and the guide's page on agent \
             programs says how to write {name}'s file"
        )
    } else {
        format!(
            "no agent program is configured as {name}; those that are: {}",
            named.join(", ")
        )
    }))
}

/// `oath agents sign-in`.
pub(crate) fn sign_in(
    cli: &Cli,
    name: &str,
    no_browser: bool,
    store: Store,
) -> Result<(), CliError> {
    let config = configured(cli, name)?;
    sign_in_as(cli, name, &config, no_browser, store)
}

/// Sign the person in to the program `name`, configured as `config`.
pub(crate) fn sign_in_as(
    cli: &Cli,
    name: &str,
    config: &ProgramAgentConfig,
    no_browser: bool,
    store: Store,
) -> Result<(), CliError> {
    let access = access(cli)?;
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
    let typed = typed();
    let link = known_link(config);
    let signed = crate::block_on_multi(async {
        let done = if link.is_some() {
            let mut person = AtThePrompt {
                typed,
                link: link.filter(|_| !no_browser),
            };
            let mut talks = InLines::of(&mut person);
            access
                .sign_in(name, config, store.place(), &mut talks)
                .await
        } else {
            let mut terminal = TheirTerminal::taken(typed);
            access
                .sign_in(name, config, store.place(), &mut terminal)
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
pub(crate) fn sign_out(cli: &Cli, name: &str) -> Result<(), CliError> {
    // One whose file is gone may still have a sign-in here to remove.
    let host = crate::local_extensions(cli)?;
    let config = host
        .program_agents()
        .into_iter()
        .find(|(found, _)| found == name)
        .map(|(_, config)| config);
    drop(host);
    let access = access(cli)?;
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

/// What is typed at standard input, in the pieces it arrives in, read on a
/// thread of its own, which the command's end takes with it.
fn typed() -> mpsc::UnboundedReceiver<Zeroizing<Vec<u8>>> {
    let (to, typed) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut piece = Zeroizing::new([0u8; 1024]);
        while let Ok(read) = std::io::stdin().lock().read(piece.as_mut()) {
            if read == 0 || to.send(Zeroizing::new(piece[..read].to_vec())).is_err() {
                break;
            }
        }
    });
    typed
}

/// The person, where the program prints lines and reads them.
struct AtThePrompt {
    typed: mpsc::UnboundedReceiver<Zeroizing<Vec<u8>>>,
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
        let line = self.typed.recv().await?;
        let line = String::from_utf8_lossy(&line);
        Some(Secret::new(line.trim_end_matches(['\n', '\r']).to_owned()))
    }
}

/// The person's own terminal, lent to a program that signs them in as it draws:
/// every key goes to it, and all it draws is drawn. Theirs again when this is
/// let go.
struct TheirTerminal {
    typed: mpsc::UnboundedReceiver<Zeroizing<Vec<u8>>>,
    was: Option<rustix::termios::Termios>,
}

impl TheirTerminal {
    fn taken(typed: mpsc::UnboundedReceiver<Zeroizing<Vec<u8>>>) -> Self {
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
        Self { typed, was }
    }
}

impl Drop for TheirTerminal {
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
impl Talks for TheirTerminal {
    async fn hears(&mut self, printed: &[u8]) {
        let mut out = std::io::stdout();
        let _ = out.write_all(printed);
        let _ = out.flush();
    }

    async fn says(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.typed.recv().await
    }

    fn size(&self) -> (u16, u16) {
        rustix::termios::tcgetwinsize(std::io::stdout())
            .ok()
            .filter(|size| size.ws_row > 0 && size.ws_col > 0)
            .map_or((24, 80), |size| (size.ws_row, size.ws_col))
    }
}
