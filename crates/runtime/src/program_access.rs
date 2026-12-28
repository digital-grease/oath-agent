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
use oath_extensions::acp::{AcpError, Introduction};
pub use zeroize::Zeroizing;

use crate::config::{ProgramAgentsConfig, RuntimeConfig};
use crate::error::{RuntimeError, RuntimeResult};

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

    /// Sign the person in to the program `name`, configured as `config`, with
    /// `talks` at the other end of it, and keep the sign-in at `place`.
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
            let (arguments, variables) = self
                .way_it_says(name, config, &outside, &program, &own)
                .await?;
            way.sign_in = program.arguments.iter().cloned().chain(arguments).collect();
            environment = variables;
        }
        let (sign_in, refused_hosts) = outside
            .sign_in(&program, &way, &environment, &own, talks)
            .await
            .map_err(said)?;
        // One that says nothing of its own of whether it is signed in is
        // asked to open a conversation, which takes no model.
        let mut version = None;
        if by_protocol && way.check.is_empty() {
            let introduced = self
                .introduced(&outside, &program, Some(&sign_in), &own, true)
                .await?;
            match introduced.opened() {
                Some(Ok(())) => {}
                Some(Err(AcpError::NotSignedIn)) => return Err(said(ProgramError::NotKept)),
                Some(Err(error)) => {
                    return Err(refused(format!(
                        "{name}: it signed in, and opened no conversation: {error}"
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
                .and_then(|abilities| abilities.version.clone());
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

    /// What the program says, by its protocol, it is given to sign a person in
    /// at a terminal.
    async fn way_it_says(
        &self,
        name: &str,
        config: &ProgramAgentConfig,
        outside: &Outside<'_>,
        program: &Program,
        own: &Files,
    ) -> RuntimeResult<(Vec<String>, Vec<(String, String)>)> {
        let introduced = self
            .introduced(outside, program, None, own, false)
            .await
            .map_err(|error| refused(format!("{name}: {error}")))?;
        let methods = introduced
            .abilities()
            .map(|abilities| abilities.sign_ins.clone())
            .unwrap_or_default();
        let named = config
            .sign_in
            .as_ref()
            .and_then(|way| way.method.as_deref());
        let chosen = methods
            .iter()
            .filter(|method| named.is_none_or(|named| method.id == named))
            .find_map(|method| method.terminal.clone());
        chosen.ok_or_else(|| {
            let offered: Vec<String> = methods
                .iter()
                .map(|method| {
                    format!(
                        "{} ({})",
                        oath_core::text::reveal(&method.id),
                        oath_core::text::reveal(&method.name)
                    )
                })
                .collect();
            refused(if offered.is_empty() {
                format!("{name}: {}", ProgramError::NoWay)
            } else {
                format!(
                    "{name} says it signs in only by itself, by {}: where that takes a key, name \
                     it as `method` below `[sign_in]` and give the key below `[env]`; otherwise \
                     name what it is given to sign in at a terminal, as `command` below \
                     `[sign_in]`",
                    offered.join(", ")
                )
            })
        })
    }

    async fn introduced(
        &self,
        outside: &Outside<'_>,
        program: &Program,
        sign_in: Option<&ProgramSignIn>,
        own: &Files,
        opening: bool,
    ) -> RuntimeResult<Introduction> {
        let mut talk = Introducing(Introduction::new(env!("CARGO_PKG_VERSION"), opening));
        let answer = outside
            .once(program, &program.arguments, sign_in, own, Some(&mut talk))
            .await
            .map_err(|error| refused(error.to_string()))?;
        if talk.0.abilities().is_none() {
            let why = one_line(&answer.stderr).unwrap_or_default();
            return Err(refused(match talk.0.failed() {
                Some(error) => error.to_string(),
                None if why.is_empty() => "it ended without speaking its protocol".to_owned(),
                None => format!("it ended without speaking its protocol: {why}"),
            }));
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
            Some((config, way)) if !way.sign_out.is_empty() => {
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
        let answer = self
            .outside()
            .map_err(|error| Some(error.to_string()))?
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
            let introduced = self
                .introduced(&outside, &program, sign_in.as_ref(), &own, way.is_some())
                .await
                .map_err(|error| refused(format!("{name}: {error}")))?;
            standing.version = introduced
                .abilities()
                .and_then(|abilities| abilities.version.clone());
            if matches!(introduced.opened(), Some(Err(AcpError::NotSignedIn))) {
                standing.signed_in = Some(false);
            }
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

fn refused(why: impl Into<String>) -> RuntimeError {
    RuntimeError::Refused(why.into())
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
