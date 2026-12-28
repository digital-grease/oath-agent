//! A person's own business with an agent program: signing in to it and out, and
//! whether it is there, is signed in, and what it offers.
//!
//! Each is the program itself, run in its sandbox for a moment and no task, by
//! a command of the person's. Nothing here is an agent's act, so nothing is
//! recorded but the sign-in, where every sign-in is kept.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use oath_core::program_agent::ProgramAgentConfig;
use oath_core::time::Clock;
use oath_execution::account::{SignInTokens as _, TokenPlace};
use oath_execution::egress::EgressHost;
/// A page a program asks its person's browser for as it signs them in.
pub use oath_execution::program_agent::browser::{ComesBack, Page};
use oath_execution::program_agent::known::{self, Program, Way};
/// Who is at the other end of a sign-in, re-exported so the command line is
/// through this crate alone.
pub use oath_execution::program_agent::sign_in::{InLines, Person, Talks};
use oath_execution::program_agent::sign_in::{
    Outside, PROGRAM_SIGN_IN_VERSION, ProgramError, ProgramSignIn, ProgramSignInRecord,
};
use oath_execution::program_agent::start::Files;
use oath_execution::program_agent::task::own_files;
use oath_execution::sandbox::SandboxBackend;
use oath_execution::sandbox::landlock::Landlock;
use oath_execution::secret_paths::SecretRules;
pub use oath_extensions::acp::SignInMethod;
use oath_extensions::acp::{AcpError, Asks, Introduction};
pub use zeroize::Zeroizing;

use crate::config::{ProgramAgentsConfig, RuntimeConfig};
use crate::error::{RuntimeError, RuntimeResult};
use crate::program_worker::Offers;

/// Every agent program the system's and the person's files configure, enabled or
/// not, by its name. One whose file does not read is no program, which the
/// extensions' own list says.
#[must_use]
pub fn configured(
    directories: &oath_extensions::ExtensionDirectories,
) -> Vec<(String, ProgramAgentConfig)> {
    let supported = std::collections::BTreeSet::new();
    oath_extensions::discovery::discover(directories, None, &supported)
        .found
        .into_iter()
        .filter_map(|found| match found.kind {
            oath_extensions::discovery::FoundKind::ProgramAgent { name, config } => {
                Some((name, *config))
            }
            _ => None,
        })
        .collect()
}

/// Where the program `kind` is on this machine, or that it is not; `None` for
/// one only its person can say.
#[must_use]
pub fn installed(
    kind: oath_core::program_agent::ProgramKind,
    home: Option<&std::path::Path>,
) -> Option<Option<PathBuf>> {
    let known = known::known(kind)?;
    Some(home.and_then(|home| {
        let file = std::fs::canonicalize(home.join(known.installed)).ok()?;
        known::runnable(&file).then_some(file)
    }))
}

/// Whether the program `config` names signs its person in itself.
#[must_use]
pub fn signs_in(config: &ProgramAgentConfig) -> bool {
    Way::of(config).is_some()
}

/// `text` as an agent program's file, read as the host reads one.
///
/// # Errors
///
/// Returns why the host would refuse it.
pub fn read_file(text: &str) -> Result<ProgramAgentConfig, String> {
    match oath_extensions::integration::read(text) {
        Ok(read) => match read.config {
            oath_extensions::integration::Configured::Program(config) => Ok(config),
            _ => Err("it is no agent program's file".to_owned()),
        },
        Err(error) => Err(error.to_string()),
    }
}

/// `text` as an MCP server's file, judged as the host judges one.
///
/// # Errors
///
/// Returns why the host would refuse it.
pub fn read_server_file(text: &str) -> Result<(), String> {
    match oath_extensions::integration::read(text) {
        Ok(read) => match read.config {
            oath_extensions::integration::Configured::Mcp(_) => Ok(()),
            _ => Err("it is no server's file".to_owned()),
        },
        Err(error) => Err(error.to_string()),
    }
}

/// What stops a program being given a task here, and what its person can do
/// about it; found without running it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unready {
    /// What stops it.
    pub why: String,
    /// What to do.
    pub fix: String,
}

/// Why the program `name`, configured as `config`, could be given no task now
/// by a host of `programs`; empty for one that could.
#[must_use]
pub fn unready(
    programs: &ProgramAgentsConfig,
    name: &str,
    config: &ProgramAgentConfig,
) -> Vec<Unready> {
    use oath_execution::program_agent::start;
    let mut out = Vec::new();
    let mut found = |why: String, fix: String| out.push(Unready { why, fix });
    if let Err(error) = Program::find(config, programs.home.as_deref()) {
        found(
            error.to_string(),
            match known::known(config.program) {
                Some(known) => format!(
                    "install {} for this user, or name its file as `executable`",
                    known.label
                ),
                None => "name its own file, absolute, in `command`, and the folder it is in as \
                         `directory`"
                    .to_owned(),
            },
        );
    }
    let Some(way) = Way::of(config) else {
        return out;
    };
    let missing = start::missing_keyring_programs();
    if way.keyring && !missing.is_empty() {
        found(
            format!(
                "it keeps its sign-in in a keyring of its own, which needs {}, not on this system",
                missing.join(" and ")
            ),
            "install the system's packages for them (dbus and gnome-keyring)".to_owned(),
        );
    }
    if way.terminal && !start::has_terminal_program() {
        found(
            "signing in to it needs `script`, not on this system".to_owned(),
            "install util-linux's `script`".to_owned(),
        );
    }
    let signed_in = programs
        .sign_ins
        .read::<ProgramSignInRecord>(name)
        .map(|record| record.is_some_and(|record| record.tokens.is_some()));
    match signed_in {
        Ok(true) => {}
        Ok(false) => found(
            "nobody is signed in to it".to_owned(),
            format!("`oath agents sign-in {name}`"),
        ),
        Err(error) => found(
            format!("its sign-in could not be read: {error}"),
            format!("`oath agents sign-in {name}` replaces it"),
        ),
    }
    out
}

/// What begins the link a program this host knows prints to sign its person in,
/// which is opened for them; `None` for any other, which signs them in at a
/// terminal of its own.
#[must_use]
pub fn known_link(config: &ProgramAgentConfig) -> Option<&'static str> {
    known::known(config.program).map(|known| known.sign_in_link)
}

/// How long a sign-in waits for another command that holds it.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// The agent programs of this host's person, as they deal with them.
pub struct ProgramAccess {
    programs: ProgramAgentsConfig,
    /// Where what each offers is remembered, for a host of the same state.
    offers: Option<PathBuf>,
    backend: Arc<dyn SandboxBackend>,
    landlock: Landlock,
    egress: EgressHost,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for ProgramAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgramAccess").finish_non_exhaustive()
    }
}

/// What came of a sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIn {
    /// Its record.
    pub record: ProgramSignInRecord,
    /// The hosts it asked for as it signed in and was refused, where it did
    /// sign in without them.
    pub refused: Vec<String>,
}

/// What came of a sign-out. What was kept here is gone either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedOut {
    /// The program ended the sign-in with its vendor first.
    ByTheProgram,
    /// The program could not, and why, or has no way to; the vendor's own page
    /// of what is signed in ends it there.
    HereAlone(Option<String>),
    /// Nobody was signed in.
    AlreadySignedOut,
}

/// How a program stands, as a person is shown it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// Its version, in its own words.
    pub version: Option<String>,
    /// Whether it is signed in: `None` for one with no sign-in of its own.
    pub signed_in: Option<bool>,
    /// The models its person's plan has, as the program lists them, each by its
    /// own name and the one a person reads; empty for one that lists none here.
    pub models: Vec<(String, String)>,
}

impl ProgramAccess {
    /// Over the sandbox, the restriction and the gateway a host of `config`
    /// runs programs with.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a host that can run none, saying
    /// why.
    pub fn new(config: &RuntimeConfig, clock: Arc<dyn Clock>) -> RuntimeResult<Self> {
        let programs = config.program_agents.clone().ok_or_else(|| {
            refused(
                "this host runs no agent program: it has no runtime directory of its own \
                 (XDG_RUNTIME_DIR is not set)",
            )
        })?;
        let egress = crate::session::egress_host(config).ok_or_else(|| {
            refused("this host runs no agent program: it has no way out for one to its vendor")
        })?;
        Ok(Self {
            programs,
            offers: crate::program_agents::folder(config),
            backend: Arc::new(oath_execution::BubblewrapBackend::locate()),
            landlock: crate::session::landlock_at_start(config),
            egress,
            clock,
        })
    }

    /// The same, over parts a test chooses.
    #[must_use]
    pub fn over(
        programs: ProgramAgentsConfig,
        backend: Arc<dyn SandboxBackend>,
        landlock: Landlock,
        egress: EgressHost,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            programs,
            offers: None,
            backend,
            landlock,
            egress,
            clock,
        }
    }

    fn outside(&self) -> RuntimeResult<Outside<'_>> {
        crate::session::private_folder(&self.programs.runtime)
            .map_err(|error| refused(format!("its folder could not be made: {error}")))?;
        Ok(Outside {
            backend: &self.backend,
            landlock: &self.landlock,
            egress: &self.egress,
            clock: &self.clock,
            runtime: Some(&self.programs.runtime),
            browser: Some(&self.programs.tools),
        })
    }

    fn found(&self, config: &ProgramAgentConfig) -> RuntimeResult<Program> {
        Program::find(config, self.programs.home.as_deref())
            .map_err(|error| refused(error.to_string()))
    }

    fn own(&self, config: &ProgramAgentConfig) -> Files {
        own_files(
            config,
            self.programs.home.as_deref(),
            &SecretRules::built_in(),
        )
        .0
    }

    /// The ways the program `name` says, by its protocol, it signs its person in,
    /// for them to choose from: the one its configuration names, where it names
    /// one. Empty for one that is signed in as its configuration, or this host,
    /// says.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] when it could not be asked, or says
    /// none.
    pub async fn ways(
        &self,
        name: &str,
        config: &ProgramAgentConfig,
    ) -> RuntimeResult<Vec<SignInMethod>> {
        if !Way::of(config).is_some_and(|way| way.sign_in.is_empty()) {
            return Ok(Vec::new());
        }
        let program = self
            .found(config)?
            .signing_in(config)
            .map_err(|error| refused(error.to_string()))?;
        let introduced = self
            .introduced(
                name,
                &self.outside()?,
                &program,
                None,
                &self.own(config),
                Asks::Nothing,
            )
            .await
            .map_err(|error| refused(format!("{name}: {error}")))?;
        let mut offered = introduced
            .abilities()
            .map(|abilities| abilities.sign_ins.clone())
            .unwrap_or_default();
        if offered.is_empty() {
            return Err(refused(format!("{name}: {}", ProgramError::NoWay)));
        }
        let named = config
            .sign_in
            .as_ref()
            .and_then(|way| way.method.as_deref());
        if let Some(named) = named {
            let all = listed(&offered);
            offered.retain(|method| method.id == named);
            if offered.is_empty() {
                return Err(refused(format!(
                    "{name} does not sign in by {named}, which its configuration names; it does \
                     by {all}"
                )));
            }
        }
        Ok(offered)
    }

    /// Sign the person in to the program `name`, configured as `config`, with
    /// `talks` at the other end of it, and keep the sign-in at `place`. `by` is
    /// the way of its own ([`ProgramAccess::ways`]) they chose; with none, the
    /// one made at a terminal, or the only one.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] saying what stopped it, in words for
    /// its person. A sign-in already kept is then kept as it was.
    pub async fn sign_in(
        &self,
        name: &str,
        config: &ProgramAgentConfig,
        place: TokenPlace,
        by: Option<&SignInMethod>,
        talks: &mut dyn Talks,
    ) -> RuntimeResult<SignedIn> {
        let said = |error: ProgramError| refused(format!("{name}: {error}"));
        let mut way = Way::of(config).ok_or_else(|| {
            refused(format!(
                "{name} has no sign-in of its own here: its configuration gives it a key, or \
                 nothing. To have it sign in, give it a `[sign_in]`"
            ))
        })?;
        let program = self
            .found(config)?
            .signing_in(config)
            .map_err(|error| refused(error.to_string()))?;
        let own = self.own(config);
        let outside = self.outside()?;
        let by_protocol = known::known(config.program).is_none() && config.program.converses();
        let mut environment = Vec::new();
        if way.sign_in.is_empty() {
            let chosen = match by {
                Some(by) => by.clone(),
                None => the_one(name, self.ways(name, config).await?)?,
            };
            let more = match chosen.terminal {
                Some((arguments, variables)) => {
                    environment = variables;
                    arguments
                }
                None => {
                    way.terminal = false;
                    way.method = Some(chosen.id);
                    Vec::new()
                }
            };
            way.sign_in = program.arguments.iter().cloned().chain(more).collect();
        }
        let signed = if let Some(method) = way.method.clone() {
            let mut by_itself = ByItself::by(method, talks);
            let signed = outside
                .sign_in(&program, &way, &environment, &own, &mut by_itself)
                .await;
            // What it says of it comes before what its ending says.
            match by_itself.talk.failed().or_else(|| by_itself.failed()) {
                Some(error) => Err(ProgramError::NotSignedIn {
                    why: error.to_string(),
                    refused: Vec::new(),
                }),
                None => signed,
            }
        } else {
            outside
                .sign_in(&program, &way, &environment, &own, talks)
                .await
        };
        let (sign_in, refused_hosts) = signed.map_err(said)?;
        // One that says nothing of its own of whether it is signed in is
        // asked to open a conversation, which takes no model.
        let mut version = None;
        if by_protocol && way.check.is_empty() {
            let introduced = self
                .introduced(
                    name,
                    &outside,
                    &program,
                    Some(&sign_in),
                    &own,
                    Asks::ToOpen(way.method.clone()),
                )
                .await?;
            match introduced.did() {
                Some(Ok(())) => {}
                Some(Err(AcpError::NotSignedIn)) => return Err(said(ProgramError::NotKept)),
                Some(Err(error)) => {
                    return Err(refused(format!(
                        "{name}: it signed in, and opened no conversation: {}",
                        shown(error)
                    )));
                }
                None => {
                    return Err(refused(format!(
                        "{name}: it signed in, and did not say whether it could open a \
                         conversation"
                    )));
                }
            }
            version = introduced
                .abilities()
                .and_then(|abilities| one_line(abilities.version.as_deref()?));
        }
        if let Some(known) = known::known(config.program) {
            version = outside
                .ask(&program, known.version, None)
                .await
                .ok()
                .and_then(|answer| one_line(&answer.stdout));
        }
        let mut record = ProgramSignInRecord {
            schema_version: PROGRAM_SIGN_IN_VERSION,
            name: name.to_owned(),
            program: config.program,
            program_version: version,
            signed_in_at: self.clock.now().to_rfc3339(),
            tokens: None,
        };
        let store = &self.programs.sign_ins;
        let kept = |error: oath_execution::account::StoreError| {
            refused(format!("{name}'s sign-in could not be kept: {error}"))
        };
        let _held = store.lock(name, LOCK_WAIT).map_err(kept)?;
        store
            .save_anywhere(&mut record, &sign_in.to_secret(), place)
            .map_err(kept)?;
        Ok(SignedIn {
            record,
            refused: refused_hosts,
        })
    }

    async fn introduced(
        &self,
        name: &str,
        outside: &Outside<'_>,
        program: &Program,
        sign_in: Option<&ProgramSignIn>,
        own: &Files,
        asks: Asks,
    ) -> RuntimeResult<Introduction> {
        let mut talk = Introducing(Introduction::new(env!("CARGO_PKG_VERSION"), asks));
        let answer = outside
            .once(program, &program.arguments, sign_in, own, Some(&mut talk))
            .await
            .map_err(|error| refused(error.to_string()))?;
        if talk.0.abilities().is_none() {
            let why = one_line(&answer.stderr).unwrap_or_default();
            return Err(refused(match talk.0.failed() {
                Some(error) => shown(error),
                None if why.is_empty() => "it ended without speaking its protocol".to_owned(),
                None => format!("it ended without speaking its protocol: {why}"),
            }));
        }
        if let (Some(folder), Some(can)) = (&self.offers, talk.0.abilities()) {
            let at = crate::session::offers_file(folder, name);
            let mut seen = Offers::seen(talk.0.settings(), can);
            if talk.0.settings().is_empty() {
                // It opened no conversation, so what it listed in one stands.
                let before = Offers::read(&at);
                (seen.models, seen.efforts) = (before.models, before.efforts);
            }
            if crate::session::private_folder(folder).is_ok() {
                seen.remember(&at);
            }
        }
        Ok(talk.0)
    }

    /// Sign the person out of the program `name`: ended with its vendor by the
    /// program where it has a way to, and forgotten here.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] when what is kept here could not be
    /// removed.
    pub async fn sign_out(
        &self,
        name: &str,
        config: Option<&ProgramAgentConfig>,
    ) -> RuntimeResult<SignedOut> {
        let store = &self.programs.sign_ins;
        let kept = |error: oath_execution::account::StoreError| {
            refused(format!("{name}'s sign-in could not be removed: {error}"))
        };
        let _held = store.lock(name, LOCK_WAIT).map_err(kept)?;
        let record: Option<ProgramSignInRecord> = store.read(name).map_err(kept)?;
        let Some(record) = record.filter(|record| record.tokens.is_some()) else {
            return Ok(SignedOut::AlreadySignedOut);
        };
        let ended = match config.and_then(|config| Some((config, Way::of(config)?))) {
            Some((config, way)) if !way.sign_out.is_empty() || config.program.converses() => {
                self.ended_with_its_vendor(config, &way, &record).await
            }
            _ => Err(None),
        };
        store.sign_out::<ProgramSignInRecord>(name).map_err(kept)?;
        Ok(match ended {
            Ok(()) => SignedOut::ByTheProgram,
            Err(why) => SignedOut::HereAlone(why),
        })
    }

    async fn ended_with_its_vendor(
        &self,
        config: &ProgramAgentConfig,
        way: &Way,
        record: &ProgramSignInRecord,
    ) -> Result<(), Option<String>> {
        let sign_in: ProgramSignIn = self
            .programs
            .sign_ins
            .read_tokens(record)
            .map_err(|error| Some(error.to_string()))?;
        let program = self
            .found(config)
            .and_then(|program| {
                program
                    .signing_in(config)
                    .map_err(|error| refused(error.to_string()))
            })
            .map_err(|error| Some(error.to_string()))?;
        let outside = self.outside().map_err(|error| Some(error.to_string()))?;
        if way.sign_out.is_empty() {
            // Asked by its protocol, where it says it can.
            let introduced = self
                .introduced(
                    &record.name,
                    &outside,
                    &program,
                    Some(&sign_in),
                    &self.own(config),
                    Asks::ToSignOut,
                )
                .await
                .map_err(|error| Some(error.to_string()))?;
            return match introduced.did() {
                Some(Ok(())) => Ok(()),
                Some(Err(error)) => Err(Some(shown(error))),
                None => Err(None),
            };
        }
        let answer = outside
            .once(
                &program,
                &way.sign_out,
                Some(&sign_in),
                &self.own(config),
                None,
            )
            .await
            .map_err(|error| Some(error.to_string()))?;
        if answer.code == Some(0) {
            Ok(())
        } else {
            Err(one_line(&answer.stderr).or_else(|| Some("it did not say why".to_owned())))
        }
    }

    /// How the program stands: whether it runs, is signed in and what it
    /// offers. It is asked, which takes no model and nothing of its plan.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] saying what stops it being run.
    pub async fn standing(
        &self,
        name: &str,
        config: &ProgramAgentConfig,
    ) -> RuntimeResult<Standing> {
        let program = self.found(config)?;
        let own = self.own(config);
        let outside = self.outside()?;
        let failed = |error: ProgramError| refused(format!("{name}: {error}"));
        let sign_in = self.kept(name)?;
        let way = Way::of(config);
        let mut standing = Standing {
            version: None,
            signed_in: way.as_ref().map(|_| sign_in.is_some()),
            models: Vec::new(),
        };
        if let Some(known) = known::known(config.program) {
            standing.version = one_line(
                &outside
                    .ask(&program, known.version, None)
                    .await
                    .map_err(failed)?
                    .stdout,
            );
            if let Some(sign_in) = &sign_in {
                let models = outside
                    .ask(&program, known.models, Some(sign_in))
                    .await
                    .map_err(failed)?;
                standing.signed_in = Some(models.code == Some(0));
                if models.code == Some(0) {
                    standing.models = known::models(&models.stdout);
                }
            }
            return Ok(standing);
        }
        if config.program.converses() && (way.is_none() || sign_in.is_some()) {
            let asks = match &sign_in {
                Some(sign_in) => Asks::ToOpen(sign_in.method().map(str::to_owned)),
                None => Asks::Nothing,
            };
            let introduced = self
                .introduced(name, &outside, &program, sign_in.as_ref(), &own, asks)
                .await
                .map_err(|error| refused(format!("{name}: {error}")))?;
            standing.version = introduced
                .abilities()
                .and_then(|abilities| one_line(abilities.version.as_deref()?));
            if matches!(introduced.did(), Some(Err(AcpError::NotSignedIn))) {
                standing.signed_in = Some(false);
            }
            standing.models = introduced
                .settings()
                .iter()
                .filter(|setting| setting.category == "model")
                .flat_map(|setting| setting.options.iter().take(64))
                .map(|(name, title)| (name.clone(), oath_core::text::reveal(title).into_owned()))
                .collect();
        }
        Ok(standing)
    }

    /// The sign-in kept for `name`, if one is.
    fn kept(&self, name: &str) -> RuntimeResult<Option<ProgramSignIn>> {
        let unread =
            |error: oath_execution::account::StoreError| refused(format!("{name}: {error}"));
        let store = &self.programs.sign_ins;
        match store.read::<ProgramSignInRecord>(name).map_err(unread)? {
            Some(record) if record.tokens.is_some() => {
                store.read_tokens(&record).map(Some).map_err(unread)
            }
            _ => Ok(None),
        }
    }

    /// Where a known program was looked for, for a person who has yet to
    /// install it.
    #[must_use]
    pub fn home(&self) -> Option<&PathBuf> {
        self.programs.home.as_ref()
    }
}

/// A program that sees to signing its person in itself, once it is asked to by
/// its protocol. What it says is the protocol's and not its person's to read;
/// what they give it is the address a page of its ended at, and nothing else.
struct ByItself<'a> {
    talk: Introduction,
    person: &'a mut dyn Talks,
    /// What the page it asked for by its protocol is answered by.
    asked: Option<serde_json::Value>,
    comes_back: Vec<u16>,
}

impl<'a> ByItself<'a> {
    fn by(method: String, person: &'a mut dyn Talks) -> Self {
        Self {
            talk: Introduction::new(env!("CARGO_PKG_VERSION"), Asks::ToSignIn(method)),
            person,
            asked: None,
            comes_back: Vec::new(),
        }
    }

    fn failed(&self) -> Option<&AcpError> {
        self.talk.did().and_then(|did| did.as_ref().err())
    }
}

#[async_trait]
impl Talks for ByItself<'_> {
    async fn hears(&mut self, printed: &[u8]) {
        self.talk.hears(printed);
    }

    async fn says(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        if let Some(line) = self.talk.says() {
            return Some(Zeroizing::new(line));
        }
        if self.talk.done() {
            // Told no more, so it ends, and what it left is kept.
            return None;
        }
        // Nothing is asked of them before a page is, whose question is theirs to
        // answer first.
        if self.comes_back.is_empty() {
            return std::future::pending().await;
        }
        while let Some(said) = self.person.says().await {
            if ComesBack::read(&said).is_some_and(|back| self.comes_back.contains(&back.port)) {
                return Some(said);
            }
        }
        // They will say no more, and it is still at it.
        std::future::pending().await
    }

    fn done(&self) -> bool {
        self.talk.failed().is_some() || self.failed().is_some()
    }

    fn wants(&mut self) -> Option<Page> {
        while let Some((id, address)) = self.talk.wants() {
            if let Some(page) = Page::read(&address, &[]) {
                self.asked = Some(id);
                return Some(page);
            }
            self.talk.opened(&id, false);
        }
        None
    }

    async fn opens(&mut self, page: &Page) -> bool {
        self.comes_back.extend(&page.comes_back);
        let shown = self.person.opens(page).await;
        if let Some(id) = self.asked.take() {
            self.talk.opened(&id, shown);
        }
        shown
    }

    async fn told(&mut self, words: &str) {
        self.person.told(words).await;
    }
}

/// The way taken where its person chose none: at a terminal, as they would sign
/// in to it themselves, or the only one.
fn the_one(name: &str, mut offered: Vec<SignInMethod>) -> RuntimeResult<SignInMethod> {
    if let Some(at) = offered.iter().position(|method| method.terminal.is_some()) {
        return Ok(offered.swap_remove(at));
    }
    if offered.len() > 1 {
        return Err(refused(format!(
            "{name} signs in by {}: say which",
            listed(&offered)
        )));
    }
    offered
        .pop()
        .ok_or_else(|| refused(format!("{name}: {}", ProgramError::NoWay)))
}

/// `offered`, as a person reads them.
fn listed(offered: &[SignInMethod]) -> String {
    let named: Vec<String> = offered
        .iter()
        .map(|method| {
            format!(
                "{} ({})",
                oath_core::text::reveal(&method.id),
                oath_core::text::reveal(&method.name)
            )
        })
        .collect();
    named.join(", ")
}

fn refused(why: impl Into<String>) -> RuntimeError {
    RuntimeError::Refused(why.into())
}

/// What a program said went wrong, as a person may be shown it.
fn shown(error: &AcpError) -> String {
    oath_core::text::reveal(&error.to_string()).into_owned()
}

/// The first line with anything on it, as a person may be shown it.
fn one_line(text: &str) -> Option<String> {
    let line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    Some(
        oath_core::text::reveal(line)
            .chars()
            .take(200)
            .collect::<String>(),
    )
}

/// An introduction, at the other end of a run.
struct Introducing(Introduction);

#[async_trait]
impl Talks for Introducing {
    async fn hears(&mut self, printed: &[u8]) {
        self.0.hears(printed);
    }

    async fn says(&mut self) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        match self.0.says() {
            Some(said) => Some(zeroize::Zeroizing::new(said)),
            // Kept open: what it is told next follows what it answers.
            None => std::future::pending().await,
        }
    }

    fn done(&self) -> bool {
        self.0.done()
    }
}
