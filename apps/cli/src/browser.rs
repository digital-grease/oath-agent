//! `oath browser`: an agent's browser watched and taken over, and the sites a person signed in to
//! for their agents.
//!
//! It is watched on a page of its person's own browser, which this serves on the machine they are
//! at, wherever the host is.
//!
//! They sign in themselves, in a window of the browser they have installed, and no agent is there.
//! What is read of it here is what the site keeps of them, once they say they are done or close
//! it, and it is kept as any sign-in is. What it lets an agent reach is told before it is.

use std::io::{BufRead as _, IsTerminal as _, Write as _};

use std::sync::Arc;

use async_trait::async_trait;
use oath_core::ids::BrowserId;
use oath_protocol::watching::{
    BrowserGiveBackResult, BrowserInput, BrowserInputResult, BrowserLookResult, BrowserSummary,
};
use oath_runtime::browsers::{SigningIn, SigningInUnseen, Sites, site_named, there_is_a_screen};
use oath_watching::Watched;

use crate::accounts::Store;
use crate::reference::SessionRef;
use crate::{CliError, Endpoint};

/// `oath browser`, and what follows it.
#[derive(Debug, Clone, clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct BrowserArgs {
    #[command(subcommand)]
    command: Option<BrowserCommand>,
    /// Those of this session's agents alone.
    #[arg(long, value_name = "SESSION")]
    session: Option<SessionRef>,
    /// Print the address to open rather than opening a browser.
    #[arg(long)]
    no_open: bool,
}

impl BrowserArgs {
    /// The session it names, if one.
    pub(crate) fn session(&self) -> Option<&SessionRef> {
        self.session.as_ref()
    }

    /// Whether it watches what a host's agents have.
    pub(crate) const fn watches(&self) -> bool {
        self.command.is_none()
    }
}

#[derive(Debug, Clone, clap::Subcommand)]
pub(crate) enum BrowserCommand {
    /// Sign in to a site for your agents' browser.
    ///
    /// A window of your browser opens with a profile of its own, and you sign
    /// in there as you would, with your password manager's copy, your passkey
    /// or your phone. No agent is there while you do. An agent is then let in
    /// as you at that site alone, each time you say yes to it for a session,
    /// and each change its pages would send there is put to you first. Signing
    /// in again replaces it.
    #[command(visible_alias = "login")]
    SignIn {
        /// The site: `example.com`, or the address its sign-in is at.
        site: String,
        /// Keep your sign-in at this site too, which the first signs you in
        /// through; may be repeated. Asked for when not given.
        #[arg(long, value_name = "SITE")]
        with: Vec<String>,
        /// Keep it without asking, with none but those `--with` names.
        #[arg(long)]
        yes: bool,
        /// Where the sign-in is kept: your keyring, or a protected file in the
        /// host's state directory.
        #[arg(long, value_enum, default_value = "keyring")]
        store: Store,
        /// Sign in on a page this serves rather than in a window, as is done where
        /// there is no screen: a passkey does not answer there.
        #[arg(long)]
        by_page: bool,
    },
    /// List the sites you are signed in to for your agents.
    Sites,
    /// Let your agents' browser start, where your system keeps it from that.
    ///
    /// A browser keeps each page in a sandbox of its own, inside the one oath
    /// runs it in, and Ubuntu holds programs in a sandbox from making another:
    /// there no agent has a browser until you let it. This changes nothing. It
    /// prints a short script that does, the same for every browser, for you to
    /// read and then run: `oath browser allow | sudo sh`.
    Allow {
        /// Print what takes it back instead.
        #[arg(long)]
        remove: bool,
    },
    /// Forget your sign-in to a site. The site itself may still count it as
    /// one of your sessions until you end it there.
    #[command(visible_alias = "logout")]
    SignOut {
        /// The site, as `oath browser sites` lists it.
        site: String,
    },
}

/// Run it.
pub(crate) fn run(remote: Option<&Endpoint>, args: &BrowserArgs) -> Result<(), CliError> {
    match &args.command {
        Some(command) => of_the_sites(command),
        None => watch(
            remote,
            args.session.as_ref().map(SessionRef::id),
            !args.no_open,
        ),
    }
}

/// Say where a page is, on which its person is `to` do something.
fn say_where(shown: &oath_watching::Shown, to: &str) {
    if shown.opened {
        println!("A page opens in your browser, to {to}. If none does, open this address, once:");
    } else {
        println!("Open this address, once, to {to}:");
    }
    println!("  {}", shown.address);
    if !there_is_a_screen() {
        println!(
            "If you are at another computer, bring its port to yours first: `ssh -L \
             {port}:127.0.0.1:{port} <this computer>`.",
            port = shown.port
        );
    }
    let _ = std::io::stdout().flush();
}

/// `oath browser`: what the agents of a host have, on a page, until this is stopped.
fn watch(
    remote: Option<&Endpoint>,
    session: Option<oath_core::ids::SessionId>,
    opens: bool,
) -> Result<(), CliError> {
    let endpoint = remote.cloned().ok_or_else(|| {
        CliError::Usage(
            "no daemon serves here, so no agent is at work: `oath` opens a session, and this \
             shows the browser its agent has"
                .to_owned(),
        )
    })?;
    crate::block_on_multi(async move {
        let (client, _events) =
            oath_protocol::client::Client::connect(&endpoint, "oath browser", Vec::new()).await?;
        let hosts = oath_watching::Hosts::new(Arc::new(client), session);
        let (over, until) = tokio::sync::watch::channel(false);
        let shown = oath_watching::show(Arc::new(hosts), opens, until)
            .await
            .map_err(|error| CliError::Usage(format!("it could not be shown: {error}")))?;
        say_where(&shown, "see your agents' browser");
        println!("It is shown until you stop this with Ctrl-C.");
        let _ = tokio::signal::ctrl_c().await;
        let _ = over.send(true);
        Ok(())
    })
}

/// A browser no agent has, in which its person signs in to a site by a page of this command's.
struct SigningInOnAPage {
    alone: oath_daemon::watching::Alone,
    says: String,
    done: tokio::sync::watch::Sender<bool>,
}

#[async_trait]
impl Watched for SigningInOnAPage {
    fn signing_in(&self) -> Option<String> {
        Some(self.says.clone())
    }

    async fn list(&self) -> Result<Vec<BrowserSummary>, String> {
        Ok(vec![self.alone.listed()])
    }

    async fn look(
        &self,
        _: BrowserId,
        after: u64,
        wait_ms: u32,
    ) -> Result<BrowserLookResult, String> {
        self.alone.look(after, wait_ms).await
    }

    async fn take_over(&self, _: BrowserId) -> Result<(), String> {
        Ok(())
    }

    /// They are signed in.
    async fn give_back(
        &self,
        _: BrowserId,
        _: Option<bool>,
    ) -> Result<BrowserGiveBackResult, String> {
        let _ = self.done.send(true);
        Ok(BrowserGiveBackResult {
            as_you_at: None,
            asks_about: None,
        })
    }

    async fn input(
        &self,
        _: BrowserId,
        inputs: Vec<BrowserInput>,
    ) -> Result<BrowserInputResult, String> {
        self.alone.input(inputs).await
    }

    async fn end(&self, _: BrowserId) -> Result<(), String> {
        Err("stop the command it is shown by".to_owned())
    }
}

/// Sign in to the site `written` names, as `oath browser sign-in` does with nothing else said.
pub(crate) fn sign_in_now(written: &str) -> Result<(), CliError> {
    of_the_sites(&BrowserCommand::SignIn {
        site: written.to_owned(),
        with: Vec::new(),
        yes: false,
        store: Store::Keyring,
        by_page: false,
    })
}

/// How a person signs in: in a window, or on a page.
enum Signing {
    Window(Box<SigningIn>),
    Page(Box<SigningInUnseen>),
}

impl Signing {
    fn went_through(&self) -> (Vec<String>, Vec<String>) {
        match self {
            Self::Window(signing) => signing.went_through(),
            Self::Page(signing) => signing.went_through(),
        }
    }

    fn machines(&self) -> Vec<String> {
        match self {
            Self::Window(signing) => signing.machines(),
            Self::Page(signing) => signing.machines(),
        }
    }

    async fn keeps(self, with: &[String]) -> Result<oath_runtime::browsers::Keeps, String> {
        match self {
            Self::Window(signing) => signing.keeps(with).await,
            Self::Page(signing) => signing.keeps(with).await,
        }
    }
}

/// Whether AppArmor's additions here hold what [`allow`] prints the script for.
pub(crate) fn is_let_by_its_person() -> bool {
    use oath_runtime::browsers::allow;
    std::fs::read(allow::ADDED)
        .is_ok_and(|added| String::from_utf8_lossy(&added).contains(allow::MARK))
}

/// Print what lets a browser make its own sandbox, or takes that back. Where there is nothing to
/// let or to take back it prints nothing to run, and says why on standard error.
fn allow(remove: bool) -> Result<(), CliError> {
    use oath_runtime::browsers::{BrowserStanding, allow, browser_standing};
    // What is written there is taken back whether or not a sandbox runs here.
    let nothing = if remove && is_let_by_its_person() {
        None
    } else {
        let stands = crate::block_on_multi(async {
            browser_standing().await.map_err(|why| {
                CliError::Usage(format!(
                    "whether this system holds your agents' browser cannot be told, since no \
                     sandbox runs here: {why}"
                ))
            })
        })?;
        match (remove, stands) {
            (false, BrowserStanding::Held) | (true, BrowserStanding::Let) => None,
            (true, _) => Some("nothing to take back: no browser is let by what this prints"),
            (false, BrowserStanding::Let) => {
                Some("nothing to let: your agents' browser is let already")
            }
            (false, BrowserStanding::Free) => Some(
                "nothing to let: this system does not hold your agents' browser. `oath doctor \
                 --environment` tries it, and says what is wrong where it does not start",
            ),
        }
    };
    if let Some(nothing) = nothing {
        eprintln!("{nothing}");
        return Ok(());
    }
    print!("{}", allow::script(remove));
    if std::io::stdout().is_terminal() {
        let remove = if remove { " --remove" } else { "" };
        eprintln!(
            "\nNothing is changed yet. To run it: `oath browser allow{remove} | sudo sh`; or keep \
             it first: `oath browser allow{remove} > allow.sh`, then `sudo sh allow.sh`."
        );
    }
    Ok(())
}

fn of_the_sites(command: &BrowserCommand) -> Result<(), CliError> {
    let sites = Sites::installed().ok_or_else(|| {
        CliError::Usage("no state directory: neither XDG_STATE_HOME nor HOME is set".to_owned())
    })?;
    match command {
        BrowserCommand::SignIn {
            site,
            with,
            yes,
            store,
            by_page,
        } => sign_in(&sites, site, with, *yes, *store, *by_page),
        BrowserCommand::Sites => list(&sites),
        BrowserCommand::Allow { remove } => allow(*remove),
        BrowserCommand::SignOut { site } => {
            let (named, _) = site_named(site).map_err(CliError::Usage)?;
            sites
                .sign_out(&named.name)
                .map_err(|error| CliError::Usage(error.to_string()))?;
            println!(
                "Forgotten: no agent is let in at {} as you. The site may still count it as one \
                 of your sessions, which you end there.",
                named.name
            );
            Ok(())
        }
    }
}

/// What a sign-in reaches, in words: `example.com and all below it`.
fn in_words(reaches: &[String]) -> String {
    let below = |host: &str| {
        reaches
            .iter()
            .any(|one| one.strip_prefix('.') == Some(host))
    };
    let mut names: Vec<String> = Vec::new();
    for one in reaches {
        let host = one.trim_start_matches('.');
        let name = if below(host) {
            format!("{host} and all below it")
        } else {
            host.to_owned()
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.is_empty() {
        "no site by its cookies".to_owned()
    } else {
        names.join(", ")
    }
}

fn list(sites: &Sites) -> Result<(), CliError> {
    let all = sites
        .list()
        .map_err(|error| CliError::Usage(error.to_string()))?;
    if all.is_empty() {
        println!(
            "You are signed in to no site for your agents: `oath browser sign-in example.com` \
             does it."
        );
    }
    for one in all {
        println!("{}", one.site);
        println!("  signed in       {}", one.signed_in_at.to_rfc3339());
        if let Some(at) = one.renewed_at {
            println!("  last renewed    {}", at.to_rfc3339());
        }
        println!("  is sent to      {}", in_words(&one.reaches));
        if !one.with.is_empty() {
            println!("  with            {}", one.with.join(", "));
        }
        if let Some(why) = sites.unread(&one) {
            println!(
                "  cannot be read  {why}; `oath browser sign-in {}` signs in again",
                one.site
            );
        }
    }
    Ok(())
}

/// Lines typed at the terminal, each given as it is.
fn lines() -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let (tell, told) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if tell.send(line).is_err() {
                return;
            }
        }
    });
    told
}

/// Until somebody ends this command, or its terminal goes: what it keeps for the while is removed as
/// it ends.
async fn ended() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut asked), Ok(mut hung_up)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = asked.recv() => {}
        _ = hung_up.recv() => {}
    }
}

async fn yes(
    prompt: &str,
    typed: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
) -> Result<bool, CliError> {
    print!("{prompt} [y/N]: ");
    let _ = std::io::stdout().flush();
    let answer = typed
        .recv()
        .await
        .ok_or_else(|| CliError::Usage("it was not answered".to_owned()))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn sign_in(
    sites: &Sites,
    written: &str,
    with: &[String],
    answered: bool,
    store: Store,
    by_page: bool,
) -> Result<(), CliError> {
    let (site, begins) = site_named(written).map_err(CliError::Usage)?;
    let name = site.name.clone();
    let mut with: Vec<String> = with
        .iter()
        .map(|one| site_named(one).map(|(site, _)| site.name))
        .collect::<Result<_, _>>()
        .map_err(CliError::Usage)?;
    let settings = &crate::config_in_effect().settings.browser;
    let browser =
        oath_runtime::browsers::found(settings).map_err(|why| CliError::Usage(why.to_string()))?;
    let by_page = by_page || !there_is_a_screen();
    if !answered && !std::io::stdin().is_terminal() {
        return Err(CliError::Usage(
            "this asks you what to keep, and its input is no terminal: `--yes` keeps it with \
             nobody asked once you close the window"
                .to_owned(),
        ));
    }
    let state = crate::accounts::state_root()
        .ok_or_else(|| CliError::Usage("no state directory is known".to_owned()))?;
    crate::block_on_multi(async {
        let mut typed = lines();
        let signing = if by_page {
            on_a_page(&browser, &state, site, &begins, &mut typed).await?
        } else {
            in_a_window(&browser, &state, site, &begins, answered, &mut typed).await?
        };
        let (through, apart) = signing.went_through();
        for other in apart {
            println!(
                "\nYou went by {other} on the way. No browser of an agent's has both a site of the \
                 web and a machine of your own network, so your sign-in at {name} cannot renew \
                 itself there: sign in again when it ends."
            );
        }
        if !answered {
            for other in through {
                if with.contains(&other) {
                    continue;
                }
                println!(
                    "\nYou went by {other} on the way. With your sign-in there kept too, {name} \
                     can renew yours by itself; an agent you let in at {name} could then also \
                     open {other}, and all below that name, as you."
                );
                if yes(&format!("Keep your sign-in at {other} too?"), &mut typed).await? {
                    with.push(other);
                }
            }
        }
        let machines = signing.machines();
        let keeps = signing.keeps(&with).await.map_err(CliError::Usage)?;
        if keeps.is_empty() {
            return Err(CliError::Usage(format!(
                "{name} keeps nothing of you, so nothing was kept here: were you signed in when \
                 the window closed?"
            )));
        }
        let reaches: Vec<String> = (keeps.hosts().into_iter())
            .map(|(host, below)| if below { format!(".{host}") } else { host })
            .collect();
        println!(
            "\nWhat {name} keeps of you is sent to {}. An agent has it only in a browser of its \
             own that goes nowhere else, once you say yes for its session; each change a page \
             there would send is put to you first; and what it reads there goes to its model, \
             pictures and files it takes there too.",
            in_words(&reaches)
        );
        if keeps.left() > 0 {
            println!(
                "Some of what its pages stored could not be read, such as a key they may use and \
                 not show, so {name} may ask you to sign in again."
            );
        }
        if !answered && !yes("Keep it?", &mut typed).await? {
            println!("Nothing was kept.");
            return Ok(());
        }
        let (_, place) = sites
            .keep(
                &name,
                with,
                machines,
                &keeps,
                store.place(),
                oath_runtime::host_clock().now(),
            )
            .map_err(|error| CliError::Usage(error.to_string()))?;
        println!(
            "Kept, sealed with a key in {}. Your agents are offered {name} from their next turn; \
             `oath browser sign-out {name}` forgets it.",
            match place {
                oath_runtime::accounts::Place::Keyring => "your keyring",
                oath_runtime::accounts::Place::File => "a file only you can read",
            }
        );
        Ok(())
    })
}

type Typed = tokio::sync::mpsc::UnboundedReceiver<String>;

/// Whether they stopped the command, told as it is.
fn stopped() -> CliError {
    CliError::Usage("stopped: nothing was kept".to_owned())
}

/// They sign in in a window of the browser they have, until they say so or close it.
async fn in_a_window(
    browser: &oath_runtime::browsers::Browser,
    state: &std::path::Path,
    site: oath_runtime::browsers::Site,
    begins: &str,
    answered: bool,
    typed: &mut Typed,
) -> Result<Signing, CliError> {
    println!(
        "A window of {} opens at {begins}, with a profile of its own. Sign in there as you \
         would: no agent is there, and nothing you type is seen here. It may warn that it was \
         started with a flag it does not support: that is what tells the site a person is at it.",
        browser.label
    );
    let mut signing = SigningIn::open(browser, state, site, begins)
        .await
        .map_err(CliError::Usage)?;
    if answered {
        println!("Close the window once you are signed in.");
    } else {
        println!("Once you are signed in, press Enter here, or close the window.");
    }
    tokio::select! {
        () = signing.until_closed() => {}
        line = typed.recv(), if !answered => {
            if line.is_none() {
                signing.until_closed().await;
            }
        }
        () = ended() => return Err(stopped()),
    }
    Ok(Signing::Window(Box::new(signing)))
}

/// They sign in on a page of this command's, where no window can be, until they say so there or
/// here.
async fn on_a_page(
    browser: &oath_runtime::browsers::Browser,
    state: &std::path::Path,
    site: oath_runtime::browsers::Site,
    begins: &str,
    typed: &mut Typed,
) -> Result<Signing, CliError> {
    let name = site.name.clone();
    let signing = SigningInUnseen::open(browser, state, site, begins)
        .await
        .map_err(CliError::Usage)?;
    let (done, mut is_done) = tokio::sync::watch::channel(false);
    let (over, until) = tokio::sync::watch::channel(false);
    let on = SigningInOnAPage {
        alone: oath_daemon::watching::Alone::new(signing.pages()),
        says: format!(
            "Sign in at {name} as you would, by hand here. No agent is there, and what you type \
             goes to the site alone. A passkey does not answer on this page."
        ),
        done,
    };
    let shown = oath_watching::show(Arc::new(on), there_is_a_screen(), until)
        .await
        .map_err(|error| CliError::Usage(format!("it could not be shown: {error}")))?;
    say_where(&shown, &format!("sign in at {name}"));
    println!("Say so there, or press Enter here, once you are signed in.");
    let said = async {
        // Its input at an end, only the page says so.
        if typed.recv().await.is_none() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = is_done.wait_for(|done| *done) => {}
        () = said => {}
        () = ended() => return Err(stopped()),
    }
    let _ = over.send(true);
    Ok(Signing::Page(Box::new(signing)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_sign_in_reaches_is_said_once_for_each_name() {
        let reaches = [".google.com", "mail.google.com", "google.com"].map(str::to_owned);
        assert_eq!(
            in_words(&reaches),
            "google.com and all below it, mail.google.com"
        );
        assert_eq!(in_words(&[]), "no site by its cookies");
    }
}
