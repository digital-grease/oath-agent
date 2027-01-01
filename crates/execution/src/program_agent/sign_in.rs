//! A person's sign-in to an agent program's vendor, made through the program
//! itself and kept for its runs.
//!
//! The person signs in to the program, not to this host: the program runs in
//! a sandbox, prints its vendor's link, and is given the line the person pastes
//! back. What it writes to a keyring of its own there is what is kept: this
//! host never reads it, sends it or shows it, and no request of this host's
//! carries it.
//!
//! Kept as every sign-in is ([`crate::account::SignInStore`]): a record under
//! `programs/`, holding nothing secret, and one secret under
//! `program:<name>` in the keyring or a protected file. The secret is the
//! program's own keyring file, as the program encrypted it, and the password
//! made for it, which is made anew at every sign-in.
//!
//! # What a sandbox leaves is not trusted
//!
//! The files a sign-in is are copied out by name, each a number in a folder the
//! host made, and read only once the sandbox has ended, only where each is a
//! file and no link, and only up to a bound. So a program cannot have the host
//! keep, and then show it, a file of the person's.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use oath_core::program_agent::ProgramKind;
use oath_core::time::Clock;

use super::browser::{Door, Page};
use super::known::{Program, Way};
use super::start::{self, Contents, Files, How, StartFolder};
use super::tools_link::{SocketFolder, ToolsBinding, ToolsLink};
use crate::account::{SignInKind, SignInRecord, SignInTokens, TokenPlace};
use crate::credential::Secret;
use crate::egress::{EgressHost, EgressRefusal, EgressSink, EgressSummary};
use crate::sandbox::landlock::Landlock;
use crate::sandbox::{
    HostBindings, SandboxBackend, SandboxRefusal, SandboxedChild, SystemLayout, WORKSPACE_TARGET,
    WorkspaceAccess, derive_spec, extension_bindings, with_extensions, with_gateway, with_landlock,
    with_tools,
};

/// The schema version of a record this build writes and reads.
pub const PROGRAM_SIGN_IN_VERSION: u32 = 1;

/// The sign-ins of agent programs: `programs/`, and `program:<name>` in the
/// keyring.
pub const PROGRAM_SIGN_INS: SignInKind = SignInKind {
    directory: "programs",
    keyring_prefix: "program",
    valid_name: oath_core::extension::valid_skill_name,
    sealed: false,
};

/// The largest file of a sign-in kept. **Provisional**: a keyring holding one
/// sign-in is about a kilobyte, and the store reads at most 64 KiB of a secret.
pub const MAX_FILE_BYTES: u64 = 12 * 1024;

/// How long a person has to sign in. **Provisional**: a vendor's code is good
/// for minutes.
pub const SIGN_IN_WAIT: Duration = Duration::from_secs(10 * 60);

/// How long a question about the program itself may take. **Provisional**: the
/// slowest seen, which asks its vendor, takes three seconds.
pub const ASK_WAIT: Duration = Duration::from_secs(60);

/// The most of each stream of an answer kept. **Provisional**: a list of
/// models is a kilobyte or two.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// What the host keeps about a sign-in, none of it secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramSignInRecord {
    /// [`PROGRAM_SIGN_IN_VERSION`].
    pub schema_version: u32,
    /// The program agent's configured name.
    pub name: String,
    /// Which program it is a sign-in of.
    pub program: ProgramKind,
    /// The version the program said it was.
    pub program_version: Option<String>,
    /// When the person signed in, RFC 3339.
    pub signed_in_at: String,
    /// Where the sign-in is; absent once signed out.
    pub tokens: Option<TokenPlace>,
}

impl SignInRecord for ProgramSignInRecord {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self, name: &str) -> Result<(), String> {
        if self.schema_version != PROGRAM_SIGN_IN_VERSION || self.name != name {
            return Err("another version's, or another program's".to_owned());
        }
        Ok(())
    }

    fn tokens(&self) -> Option<TokenPlace> {
        self.tokens
    }

    fn set_tokens(&mut self, place: Option<TokenPlace>) {
        self.tokens = place;
    }

    /// Never known: only the program reads its own sign-in, and renews it.
    fn access_expires_at(&self) -> Option<i64> {
        None
    }

    fn set_access_expires_at(&mut self, _at: Option<i64>) {}

    fn sign_out(&mut self) {
        self.tokens = None;
    }
}

/// A sign-in as it is kept: the program's own files, as it wrote them, and what
/// its keyring opens with, where it needs one.
pub struct ProgramSignIn {
    password: Secret,
    keyring: bool,
    files: Files,
    method: Option<String>,
}

/// [`ProgramSignIn`] as the one secret kept.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    password: String,
    keyring: bool,
    files: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    method: Option<String>,
}

impl std::fmt::Debug for ProgramSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProgramSignIn")
    }
}

impl ProgramSignIn {
    /// What a run is started with to be signed in, `beside` it laid over it,
    /// each a file of its home. What opens its keyring is told it as it starts
    /// ([`ProgramSignIn::first_line`]).
    #[must_use]
    pub fn contents(&self, beside: Files) -> Contents<'static> {
        let mut home = self.files.clone();
        home.retain(|(name, _)| beside.iter().all(|(over, _)| over != name));
        home.extend(beside);
        Contents {
            home,
            keyring: self.keyring,
            ..Contents::default()
        }
    }

    /// The files it is, each by its path below the program's home.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.files.iter().map(|(name, _)| name.as_str())
    }

    /// The way its person signed in, by the program's own name for it, where the
    /// program sees to that itself: one that asks to be told it again at each
    /// start is.
    #[must_use]
    pub fn method(&self) -> Option<&str> {
        self.method.as_deref()
    }

    /// The first line of a signed-in run's standard input, for a program with a
    /// keyring: what opens it, and the end of the line.
    #[must_use]
    pub fn first_line(&self) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        self.keyring.then(|| first_line(&self.password))
    }
}

impl SignInTokens for ProgramSignIn {
    fn to_secret(&self) -> Secret {
        let encoding = base64::engine::general_purpose::STANDARD;
        let kept = Kept {
            password: self.password.expose_to_send().to_owned(),
            keyring: self.keyring,
            files: self
                .files
                .iter()
                .map(|(name, content)| (name.clone(), encoding.encode(content)))
                .collect(),
            method: self.method.clone(),
        };
        // A map of strings has no way to fail to be written.
        Secret::new(serde_json::to_string(&kept).unwrap_or_default())
    }

    fn from_secret(material: &Secret) -> Result<Self, String> {
        let wrong = || "not a program's sign-in as this build keeps one".to_owned();
        let kept: Kept = serde_json::from_str(material.expose_to_send()).map_err(|_| wrong())?;
        let encoding = base64::engine::general_purpose::STANDARD;
        if kept.password.is_empty() || kept.files.is_empty() {
            return Err(wrong());
        }
        Ok(Self {
            password: Secret::new(kept.password),
            keyring: kept.keyring,
            method: kept.method,
            files: kept
                .files
                .into_iter()
                .map(|(name, content)| Ok((name, encoding.decode(content).map_err(|_| wrong())?)))
                .collect::<Result<_, String>>()?,
        })
    }

    /// What opens it: there is no access token this host knows of.
    fn access(&self) -> &Secret {
        &self.password
    }
}

/// Whoever is at the other end of a run's standard streams.
#[async_trait]
pub trait Talks: Send {
    /// What the program printed, as it printed it.
    async fn hears(&mut self, printed: &[u8]);

    /// What it is told next; `None` once it is told no more. Dropped unfinished
    /// whenever the program prints, and asked for again, so an implementation
    /// loses nothing to that.
    async fn says(&mut self) -> Option<zeroize::Zeroizing<Vec<u8>>>;

    /// Whether all that was wanted of it has been heard, so that it is ended.
    fn done(&self) -> bool {
        false
    }

    /// How many rows and columns the terminal it is drawn on has.
    fn size(&self) -> (u16, u16) {
        (24, 80)
    }

    /// The next page it has asked for in what it said, rather than by opening it;
    /// it is then put to them as any other is ([`Talks::opens`]).
    fn wants(&mut self) -> Option<Page> {
        None
    }

    /// It asks for `page` in its person's browser, as it signs them in: whether
    /// they were shown it, which is what it is told. Its person says whether
    /// their browser goes there.
    async fn opens(&mut self, page: &Page) -> bool {
        let _ = page;
        false
    }

    /// It asked for `page`, which is not opened: at the port of another program
    /// on this machine, whose page it is. Always `false`, for the program.
    async fn refuses(&mut self, page: &Page) -> bool {
        self.told(&format!(
            "It asked for a page at {}, which is another program's on this machine, so it is not \
             opened.",
            page.site
        ))
        .await;
        false
    }

    /// Something of the host's for whoever is there, about a page.
    async fn told(&mut self, words: &str) {
        let _ = words;
    }
}

/// The person signing in to a program that prints lines and reads them: what it
/// says is shown to them, and the lines they type are given to it.
#[async_trait]
pub trait Person: Send {
    /// Show them what the program printed, with nothing in it that would move
    /// their cursor or hide from them.
    async fn show(&mut self, said: &str);

    /// The next line they type; `None` once they will type no more. Dropped
    /// unfinished whenever the program prints, and asked for again, so an
    /// implementation loses nothing to that.
    async fn line(&mut self) -> Option<Secret>;
}

/// [`Person`] at the other end of a run.
pub struct InLines<'a> {
    person: &'a mut dyn Person,
    /// Bytes that end part way through a character, shown with the next.
    unshown: Vec<u8>,
}

impl std::fmt::Debug for InLines<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InLines").finish_non_exhaustive()
    }
}

impl<'a> InLines<'a> {
    /// `person`, spoken to in lines.
    pub fn of(person: &'a mut dyn Person) -> Self {
        Self {
            person,
            unshown: Vec::new(),
        }
    }
}

#[async_trait]
impl Talks for InLines<'_> {
    async fn hears(&mut self, printed: &[u8]) {
        self.unshown.extend_from_slice(printed);
        let whole = whole_characters(&self.unshown);
        let said = String::from_utf8_lossy(&self.unshown[..whole]).into_owned();
        self.unshown.drain(..whole);
        self.person
            .show(&oath_core::text::reveal_keeping_lines(&said))
            .await;
    }

    async fn says(&mut self) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        self.person.line().await.map(|line| first_line(&line))
    }
}

/// Why a program could not be asked, or a sign-in was not kept. Its text is for
/// the person, and carries nothing of the sign-in's.
#[derive(Debug, thiserror::Error)]
pub enum ProgramError {
    /// The system lacks what gives a run a terminal of its own.
    #[error(
        "its sign-in needs a terminal of its own, which `{}` gives, and this system does not have it",
        start::TERMINAL_PROGRAM
    )]
    NoTerminal,
    /// It says no way to sign in.
    #[error(
        "it does not say how it signs a person in: name what it is given to, as `command` below `[sign_in]`"
    )]
    NoWay,
    /// It left more than a sign-in is, and which of it is one is its person's
    /// to say.
    #[error("it left more than a sign-in: name the files that hold it, as `files` below `[sign_in]`, among: {}", shown(.0))]
    LeftTooMuch(Vec<String>),
    /// The system lacks what a separate keyring needs.
    #[error("a program's own keyring needs {}, which this system does not have", .0.join(" and "))]
    NoKeyring(Vec<&'static str>),
    /// The sandbox would not run it, and nothing ran.
    #[error("the sandbox would not run it: {}", .0.detail)]
    Refused(SandboxRefusal),
    /// Something the host does for it failed.
    #[error("it could not be run: {0}")]
    Host(String),
    /// It ran past its time and was ended.
    #[error("it did not finish in time")]
    OutOfTime,
    /// It ended saying it had not signed in.
    #[error("it did not sign in{}{}", said(.why), turned_away(.refused))]
    NotSignedIn {
        /// Why, in its own words, where it said.
        why: String,
        /// The hosts it asked for and was refused.
        refused: Vec<String>,
    },
    /// It said it had signed in and left no sign-in to keep, or one a new
    /// sandbox was not signed in by.
    #[error("it said it signed in, and what it kept does not sign it in again")]
    NotKept,
}

fn first_line(password: &Secret) -> zeroize::Zeroizing<Vec<u8>> {
    let mut line = zeroize::Zeroizing::new(password.expose_to_send().as_bytes().to_vec());
    line.push(b'\n');
    line
}

fn said(why: &str) -> String {
    let why = why.trim();
    if why.is_empty() {
        String::new()
    } else {
        format!(": {}", oath_core::text::reveal(why))
    }
}

/// `names`, which the program chose, as a person may be shown them.
fn shown(names: &[String]) -> String {
    let names: Vec<_> = names.iter().map(|n| oath_core::text::reveal(n)).collect();
    names.join(", ")
}

/// The hosts a program was refused, as whoever configures it is told them.
fn turned_away(refused: &[String]) -> String {
    if refused.is_empty() {
        String::new()
    } else {
        format!(
            "; it asked for {}, which its configuration does not name",
            shown(refused)
        )
    }
}

/// Where and how a program is run outside any session: for the person's own
/// commands, about the program and never on a project's files. Nothing is
/// recorded, since no agent acts.
#[derive(Clone, Copy)]
pub struct Outside<'a> {
    /// What confines it.
    pub backend: &'a Arc<dyn SandboxBackend>,
    /// What this host found of Landlock's restriction.
    pub landlock: &'a Landlock,
    /// Its way out.
    pub egress: &'a EgressHost,
    /// The host's clock.
    pub clock: &'a Arc<dyn Clock>,
    /// The host's own runtime directory, where what it is started from is
    /// written; the system's temporary directory when absent.
    pub runtime: Option<&'a Path>,
    /// What a program opens a page with as it signs its person in, in their own
    /// browser ([`super::browser`]); it opens none when absent.
    pub browser: Option<&'a ToolsLink>,
}

impl std::fmt::Debug for Outside<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outside").finish_non_exhaustive()
    }
}

/// What a program answered to a question about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Its exit code; `None` for one a signal ended.
    pub code: Option<i32>,
    /// What it printed.
    pub stdout: String,
    /// What it complained of.
    pub stderr: String,
    /// Each host and port it asked for and was refused, once, in the order
    /// first asked for.
    pub refused: Vec<String>,
}

impl Outside<'_> {
    /// Ask the program about itself, signed in as `sign_in` where one is
    /// given.
    ///
    /// # Errors
    ///
    /// Returns [`ProgramError`] when it could not be run, or not in time.
    pub async fn ask(
        &self,
        program: &Program,
        arguments: &[impl AsRef<str> + Sync],
        sign_in: Option<&ProgramSignIn>,
    ) -> Result<Answer, ProgramError> {
        self.once(program, arguments, sign_in, &Vec::new(), None)
            .await
    }

    /// The same, with `own`, its person's files, laid in its home, and `talks` at
    /// the other end of it, until that has heard what it wants.
    ///
    /// # Errors
    ///
    /// As [`Outside::ask`].
    pub async fn once(
        &self,
        program: &Program,
        arguments: &[impl AsRef<str> + Sync],
        sign_in: Option<&ProgramSignIn>,
        own: &Files,
        talks: Option<&mut dyn Talks>,
    ) -> Result<Answer, ProgramError> {
        let contents = match sign_in {
            Some(sign_in) => sign_in.contents(own.clone()),
            None => Contents {
                home: own.clone(),
                ..Contents::default()
            },
        };
        let folder = self.empty_folder()?;
        self.run(
            program,
            Start {
                how: How::Plain,
                command: &command_of(program, arguments),
                contents: &contents,
                opens: sign_in.filter(|s| s.keyring).map(|s| &s.password),
                folder: folder.path(),
                browser: None,
                wait: ASK_WAIT,
            },
            talks,
        )
        .await
    }

    /// Sign the person in through the program, in the way `way` says, and
    /// return what to keep. `signed_in` is asked of a new sandbox started from
    /// that alone, as every run is, before this returns.
    ///
    /// # Errors
    ///
    /// Returns [`ProgramError`] when they were not signed in, or it was not
    /// kept.
    pub async fn sign_in(
        &self,
        program: &Program,
        way: &Way,
        environment: &[(String, String)],
        own: &Files,
        talks: &mut dyn Talks,
    ) -> Result<(ProgramSignIn, Vec<String>), ProgramError> {
        if way.keyring {
            let missing = start::missing_keyring_programs();
            if !missing.is_empty() {
                return Err(ProgramError::NoKeyring(missing));
            }
        }
        if way.terminal && !start::has_terminal_program() {
            return Err(ProgramError::NoTerminal);
        }
        let password = new_password()?;
        let mut files = way.files.clone();
        if way.keyring && !files.is_empty() {
            files.extend(
                KEYRING_FILES
                    .iter()
                    .filter(|file| !way.files.iter().any(|named| named == *file))
                    .map(|file| (*file).to_owned()),
            );
        }
        let mut command: Vec<String> = Vec::new();
        if !environment.is_empty() {
            command.push("/usr/bin/env".to_owned());
            command.extend(
                environment
                    .iter()
                    .map(|(name, value)| format!("{name}={value}")),
            );
        }
        command.extend(command_of(program, &way.sign_in));
        // One known to print its page's address is opened that, and no other.
        let browser = self.browser.filter(|_| way.browser);
        let opens_with = browser.map(ToolsLink::browser).unwrap_or_default();
        let contents = Contents {
            home: own.clone(),
            keyring: way.keyring,
            keep: &files,
            terminal: way.terminal.then_some(start::AtTerminal {
                command: &command,
                size: talks.size(),
            }),
            browser: &opens_with,
            ..Contents::default()
        };
        let folder = self.empty_folder()?;
        let at_terminal = start::at_terminal();
        let answer = self
            .run(
                program,
                Start {
                    how: if way.method.is_some() {
                        How::KeepOnceTold
                    } else {
                        How::Keep
                    },
                    command: if way.terminal { &at_terminal } else { &command },
                    contents: &contents,
                    opens: way.keyring.then_some(&password),
                    folder: folder.path(),
                    browser,
                    wait: SIGN_IN_WAIT,
                },
                Some(talks),
            )
            .await?;
        if answer.code != Some(0) {
            return Err(ProgramError::NotSignedIn {
                // At a terminal of its own it has said why there.
                why: if way.terminal {
                    String::new()
                } else {
                    answer.stderr
                },
                refused: answer.refused,
            });
        }
        let mut kept = Vec::new();
        if files.is_empty() {
            kept = all_left(folder.path(), own)?;
        } else {
            for (at, name) in files.iter().enumerate() {
                if let Some(content) = read_left(&folder.path().join(at.to_string()))? {
                    kept.push((name.clone(), content));
                }
            }
        }
        if kept.is_empty() {
            return Err(ProgramError::NotKept);
        }
        let kept = ProgramSignIn {
            password,
            keyring: way.keyring,
            files: kept,
            method: way.method.clone(),
        };
        // Asked in a new sandbox, from what is kept and nothing else, as
        // every run is started.
        if !way.check.is_empty() {
            let again = self
                .once(program, &way.check, Some(&kept), own, None)
                .await?;
            if again.code != Some(0) {
                return Err(ProgramError::NotKept);
            }
        }
        Ok((kept, answer.refused))
    }

    fn empty_folder(&self) -> Result<super::OwnFolder, ProgramError> {
        super::OwnFolder::new(self.runtime, "oath-program-work-")
            .map_err(|e| ProgramError::Host(e.to_string()))
    }

    /// Run the program once, as `start` says.
    async fn run(
        &self,
        program: &Program,
        start: Start<'_>,
        talks: Option<&mut dyn Talks>,
    ) -> Result<Answer, ProgramError> {
        let Start {
            how,
            command,
            contents,
            opens,
            folder,
            browser,
            wait,
        } = start;
        let host = |e: std::io::Error| ProgramError::Host(e.to_string());
        let start = StartFolder::write(self.runtime, contents).map_err(host)?;
        // Held until the run has ended, as what it is started from is.
        let pages = browser
            .map(|_| match self.runtime {
                Some(within) => SocketFolder::new(within),
                None => SocketFolder::new(&std::env::temp_dir()),
            })
            .transpose()
            .map_err(host)?;
        let mut door = pages
            .as_ref()
            .map(|pages| pages.listen().map(Door::at))
            .transpose()
            .map_err(host)?;
        let tools = pages
            .as_ref()
            .zip(browser)
            .map(|(pages, link)| ToolsBinding {
                socket: pages.socket(),
                link: link.clone(),
            });
        let mut mounts = start.mounts();
        mounts.extend(program.mounts.iter().cloned());
        let layout = SystemLayout::discover();
        let spec = derive_spec(WorkspaceAccess::ReadWrite, false, &layout);
        let mut spec = with_gateway(spec, &program.destinations, &[], &layout);
        if tools.is_some() {
            spec = with_tools(spec);
        }
        let (spec, masks) = crate::sandbox::with_covers(
            with_extensions(spec, &mounts),
            None,
            None,
            &extension_bindings(&mounts),
            self.runtime,
        )
        .map_err(host)?;
        let spec = with_landlock(spec, self.landlock);
        let refused = Arc::new(Refused::default());
        let gateway = if program.destinations.is_empty() {
            None
        } else {
            Some(
                self.egress
                    .open(
                        oath_core::ids::ProcessId::generate(),
                        program.destinations.clone(),
                        Arc::clone(self.clock),
                        Arc::clone(&refused) as Arc<dyn EgressSink>,
                    )
                    .map_err(host)?,
            )
        };
        let bindings = HostBindings {
            shared: None,
            tools,
            reader: None,
            looked_at: None,
            workspace_root: folder.to_path_buf(),
            layout,
            python_runtime: None,
            extensions: extension_bindings(&mounts),
            reserved: crate::reserved::ReservedDirectories::default(),
            egress: gateway.as_ref().map(|g| g.binding(self.egress)),
            masks: masks.clone(),
            landlock: self.landlock.step().cloned(),
            toolchain: None,
            files: None,
        };
        let prepared = self
            .backend
            .prepare(&spec, &bindings)
            .await
            .map_err(ProgramError::Refused)?;
        let Some((first, arguments)) = command.split_first() else {
            return Err(ProgramError::NoWay);
        };
        let command = start::command(how, program.environment, first, arguments);
        let spawned = self
            .backend
            .spawn(
                &prepared,
                oath_core::ids::SandboxId::generate(),
                WORKSPACE_TARGET,
                &command,
                talks.is_some() || opens.is_some(),
            )
            .map_err(host)?;
        let mut child = SandboxedChild::new(spawned, Arc::clone(self.backend)).holding_masks(masks);
        let talked = async {
            if let (Some(opens), Some(pipe)) = (opens, child.stdin.as_mut()) {
                // One that has already ended says why as it is read below.
                let _ = pipe.write_all(&first_line(opens)).await;
                let _ = pipe.flush().await;
            }
            if talks.is_none() {
                child.stdin = None;
            }
            converse(&mut child, talks, door.as_mut()).await
        };
        let ended = tokio::time::timeout(wait, talked).await;
        // Ended whole before anything it left is read, so nothing in it can
        // change what is read.
        self.backend.stop(&mut child).await;
        if let Some(gateway) = gateway {
            gateway.finish().await;
        }
        drop(start);
        let mut answer = ended.map_err(|_| ProgramError::OutOfTime)?.map_err(host)?;
        answer.refused = refused.named();
        Ok(answer)
    }
}

/// One run of a program outside any task.
struct Start<'a> {
    /// What is done with what it leaves.
    how: How,
    /// Its command.
    command: &'a [String],
    /// What its home holds.
    contents: &'a Contents<'a>,
    /// What opens its keyring, for one that has one.
    opens: Option<&'a Secret>,
    /// The folder it works in, the caller's own and empty.
    folder: &'a Path,
    /// How a page it asks for reaches the person, where one may.
    browser: Option<&'a ToolsLink>,
    /// The longest it may take.
    wait: Duration,
}

/// What a gateway outside a session records: the hosts it refused, for whoever
/// asked, and a line for the host's own log.
#[derive(Debug, Default)]
struct Refused(std::sync::Mutex<Vec<String>>);

/// The most refused hosts named. **Provisional**: a program asks for a few.
const MAX_REFUSED: usize = 16;

impl Refused {
    fn named(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl EgressSink for Refused {
    fn denied(&self, refusal: &EgressRefusal) {
        tracing::debug!(?refusal, "an agent program was refused a connection");
        if refusal.host.is_empty() {
            return;
        }
        let named = format!("{}:{}", refusal.host, refusal.port);
        let mut held = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if held.len() < MAX_REFUSED && !held.contains(&named) {
            held.push(named);
        }
    }

    fn finished(&self, _summary: &EgressSummary) {}
}

/// `program` given `arguments`, as one command.
fn command_of(program: &Program, arguments: &[impl AsRef<str>]) -> Vec<String> {
    std::iter::once(program.place.clone())
        .chain(arguments.iter().map(|word| word.as_ref().to_owned()))
        .collect()
}

/// The files a keyring of a program's own is kept in, below its home.
const KEYRING_FILES: &[&str] = &[
    ".local/share/keyrings/login.keyring",
    ".local/share/keyrings/user.keystore",
];

/// Pass on what `child` prints to `talks`, and what they say to it, until it
/// ends or they have heard enough; or, with nobody there, read what it prints.
/// A page it asks for at `door` is put to them, and an address they give that one
/// came back to is asked for there.
async fn converse(
    child: &mut SandboxedChild,
    mut talks: Option<&mut dyn Talks>,
    mut door: Option<&mut Door>,
) -> std::io::Result<Answer> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (mut from_out, mut from_err) = (vec![0u8; 4096], vec![0u8; 4096]);
    while stdout.is_some() || stderr.is_some() {
        tokio::select! {
            read = read_some(&mut stdout, &mut from_out), if stdout.is_some() => {
                match read? {
                    0 => stdout = None,
                    n => {
                        keep(&mut out, &from_out[..n]);
                        if let Some(talks) = talks.as_deref_mut() {
                            talks.hears(&from_out[..n]).await;
                            while let Some(page) = talks.wants() {
                                put(page, &mut door, talks).await;
                            }
                            if talks.done() {
                                return Ok(Answer {
                                    code: Some(0),
                                    stdout: String::from_utf8_lossy(&out).into_owned(),
                                    stderr: String::from_utf8_lossy(&err).into_owned(),
                                    refused: Vec::new(),
                                });
                            }
                        }
                    }
                }
            }
            read = read_some(&mut stderr, &mut from_err), if stderr.is_some() => {
                match read? {
                    0 => stderr = None,
                    n => keep(&mut err, &from_err[..n]),
                }
            }
            (page, answer) = next_page(&mut door), if door.is_some() => {
                let shown = match talks.as_deref_mut() {
                    Some(talks) => put(page, &mut door, talks).await,
                    None => false,
                };
                let _ = answer.send(shown);
            }
            said = next_said(&mut talks), if stdin.is_some() => {
                let Some(said) = said else {
                    stdin = None;
                    continue;
                };
                if let Some(door) = door.as_deref_mut()
                    && let Some(back) = door.comes_back(&said)
                {
                    let brought = door.brings(&back).await;
                    if let Some(talks) = talks.as_deref_mut() {
                        talks
                            .told(&match brought {
                                Ok(()) => "That address was passed on to it.".to_owned(),
                                Err(error) => {
                                    format!("That address could not be passed on to it: {error}")
                                }
                            })
                            .await;
                    }
                    continue;
                }
                if let Some(pipe) = stdin.as_mut()
                    && (pipe.write_all(&said).await.is_err() || pipe.flush().await.is_err())
                {
                    // It reads no more, and says why as it ends.
                    stdin = None;
                }
            }
        }
    }
    let ended = child.wait().await?;
    Ok(Answer {
        code: ended.code(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
        refused: Vec::new(),
    })
}

async fn read_some(
    pipe: &mut Option<impl tokio::io::AsyncRead + Unpin>,
    into: &mut [u8],
) -> std::io::Result<usize> {
    match pipe {
        Some(pipe) => pipe.read(into).await,
        None => std::future::pending().await,
    }
}

/// Put `page` to whoever is there: whether they were shown it. What it comes back
/// to is the program's from their yes on.
async fn put(mut page: Page, door: &mut Option<&mut Door>, talks: &mut dyn Talks) -> bool {
    let Some(door) = door.as_deref_mut() else {
        return talks.opens(&page).await;
    };
    let Some(held) = door.holds(&mut page) else {
        return talks.refuses(&page).await;
    };
    let shown = talks.opens(&page).await;
    if shown {
        door.opened(&page, held);
    }
    shown
}

async fn next_page(door: &mut Option<&mut Door>) -> (Page, tokio::sync::oneshot::Sender<bool>) {
    match door {
        Some(door) => door.asked().await,
        None => std::future::pending().await,
    }
}

async fn next_said(talks: &mut Option<&mut dyn Talks>) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    match talks {
        Some(talks) => talks.says().await,
        None => None,
    }
}

fn keep(kept: &mut Vec<u8>, piece: &[u8]) {
    let room = MAX_ANSWER_BYTES.saturating_sub(kept.len());
    kept.extend_from_slice(&piece[..piece.len().min(room)]);
}

/// How many of `bytes` end at a character's end: all of them, but for the
/// start of one still arriving.
fn whole_characters(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(e) if e.error_len().is_none() => e.valid_up_to(),
        Err(_) => bytes.len(),
    }
}

/// A password for a keyring of a program's own: 32 random bytes, written in
/// hexadecimal.
fn new_password() -> Result<Secret, ProgramError> {
    use ring::rand::SecureRandom as _;
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    ring::rand::SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| ProgramError::Host("the system gave no random bytes".to_owned()))?;
    let mut text = String::with_capacity(64);
    for byte in bytes.iter() {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    Ok(Secret::new(text))
}

/// The most of what a program left kept as its sign-in where nobody names which
/// files that is. **Provisional**: the store reads at most 64 KiB of a secret,
/// and this is written in base 64.
const MAX_LEFT_BYTES: usize = 40 * 1024;

/// Every file a program left in its home, copied to `folder` as it was there,
/// but for its person's `own`, which were laid there for it. More than a
/// sign-in could be is refused with what it is named, for its person to say
/// which holds it.
fn all_left(folder: &Path, own: &Files) -> Result<Files, ProgramError> {
    let refused =
        |e: std::io::Error| ProgramError::Host(format!("what it left cannot be read: {e}"));
    let (mut names, mut files, mut bytes, mut fits) = (Vec::new(), Files::new(), 0usize, true);
    let mut open = vec![(folder.to_path_buf(), String::new())];
    while let Some((at, below)) = open.pop() {
        for entry in std::fs::read_dir(&at).map_err(refused)? {
            let entry = entry.map_err(refused)?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let shown = if below.is_empty() {
                name
            } else {
                format!("{below}/{name}")
            };
            let meta = std::fs::symlink_metadata(entry.path()).map_err(refused)?;
            if meta.is_dir() {
                open.push((entry.path(), shown));
                continue;
            }
            if !meta.is_file()
                || !oath_core::program_agent::below_home(&shown)
                || own.iter().any(|(own, _)| *own == shown)
            {
                continue;
            }
            fits = fits && meta.len() <= MAX_FILE_BYTES && names.len() < MAX_LEFT_FILES;
            if names.len() < MAX_LEFT_FILES {
                names.push(shown.clone());
            }
            if fits && let Some(content) = read_left(&entry.path())? {
                bytes += content.len();
                fits = bytes <= MAX_LEFT_BYTES;
                files.push((shown, content));
            }
        }
    }
    if !fits {
        names.sort_unstable();
        return Err(ProgramError::LeftTooMuch(names));
    }
    Ok(files)
}

/// The most files of it. **Provisional**: a sign-in is one or a few.
const MAX_LEFT_FILES: usize = 32;

/// A file a sandbox left at `path`, if it left one: a file itself and never a
/// link to one, and within [`MAX_FILE_BYTES`].
fn read_left(path: &Path) -> Result<Option<Vec<u8>>, ProgramError> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let refused = |why: &str| ProgramError::Host(format!("what it left cannot be kept: {why}"));
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(refused("it is not a file")),
    };
    let metadata = file
        .metadata()
        .map_err(|_| refused("it could not be read"))?;
    if !metadata.is_file() {
        return Err(refused("it is not a file"));
    }
    let mut content = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut content)
        .map_err(|_| refused("it could not be read"))?;
    if content.len() as u64 > MAX_FILE_BYTES {
        return Err(refused("it is too large"));
    }
    Ok(Some(content))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept() -> ProgramSignIn {
        ProgramSignIn {
            password: Secret::new("opens it".to_owned()),
            keyring: true,
            files: vec![("a/login.keyring".into(), vec![0, 159, 146, 150])],
            method: None,
        }
    }

    #[test]
    fn a_sign_in_is_kept_as_one_secret_and_read_back_whole() {
        let sign_in = kept();
        let read = ProgramSignIn::from_secret(&sign_in.to_secret()).unwrap();
        assert_eq!(read.files, sign_in.files);
        assert_eq!(read.password.expose_to_send(), "opens it");
        assert_eq!(format!("{read:?}"), "ProgramSignIn");
        for wrong in [
            "",
            "{}",
            r#"{"password":"","keyring":true,"files":{"a":""}}"#,
            r#"{"password":"p","keyring":true,"files":{}}"#,
            r#"{"password":"p","keyring":true,"files":{"a":"not base64!"}}"#,
        ] {
            assert!(
                ProgramSignIn::from_secret(&Secret::new(wrong.to_owned())).is_err(),
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_runs_settings_are_the_hosts_whatever_the_sign_in_kept() {
        let mut sign_in = kept();
        sign_in
            .files
            .push(("settings.json".into(), b"theirs".to_vec()));
        let contents = sign_in.contents(vec![("settings.json".into(), b"ours".to_vec())]);
        let settings: Vec<&[u8]> = contents
            .home
            .iter()
            .filter(|(name, _)| name == "settings.json")
            .map(|(_, content)| content.as_slice())
            .collect();
        assert_eq!(settings, [b"ours"]);
        assert!(contents.keyring);
        assert!(sign_in.first_line().unwrap().ends_with(b"\n"));
        sign_in.keyring = false;
        assert!(sign_in.first_line().is_none(), "nothing reads one");
        assert!(!sign_in.contents(Vec::new()).keyring);
    }

    #[test]
    fn only_a_file_within_its_bound_is_kept_of_what_a_sandbox_left() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        assert!(read_left(&at("none")).unwrap().is_none());
        std::fs::write(at("small"), "kept").unwrap();
        assert_eq!(read_left(&at("small")).unwrap().unwrap(), b"kept");
        std::os::unix::fs::symlink("/etc/passwd", at("link")).unwrap();
        std::fs::create_dir(at("folder")).unwrap();
        std::fs::write(
            at("large"),
            vec![0; usize::try_from(MAX_FILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        rustix::fs::mkfifoat(rustix::fs::CWD, at("fifo"), rustix::fs::Mode::RWXU).unwrap();
        for refused in ["link", "folder", "large", "fifo"] {
            assert!(read_left(&at(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_character_is_shown_only_once_it_has_arrived_whole() {
        let text = "é".as_bytes();
        assert_eq!(whole_characters(&text[..1]), 0);
        assert_eq!(whole_characters(text), 2);
        assert_eq!(
            whole_characters(&[b'a', 0xff, b'b']),
            3,
            "never one to come"
        );
    }

    #[test]
    fn a_password_is_new_each_time() {
        let one = new_password().unwrap();
        let two = new_password().unwrap();
        assert_eq!(one.expose_to_send().len(), 64);
        assert_ne!(one.expose_to_send(), two.expose_to_send());
    }
}
