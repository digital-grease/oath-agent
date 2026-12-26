//! A deployment's access with no key kept: a workload's identity token
//! exchanged at Anthropic, or a program of the person's that prints access.
//!
//! This joins the exchange, `oath_inference::federation`, and the person's
//! program, `oath_execution::token_command`, to the place access is kept,
//! `oath_execution::cloud_access`, through what every sign-in does alike,
//! [`crate::sign_in`]. A [`CloudIdentity`] is the [`TokenSource`] a deployment's
//! adapter asks at each call.
//!
//! - **An exchange is made under the identity's lock**, the access read again
//!   once it is held, so two processes, or two deployments that name one
//!   identity, make one: an identity token is commonly exchanged once, and the
//!   second would be refused.
//! - **It is made to its end.** A turn cancelled while it waits leaves the
//!   exchange running, so the token it spent bought access that is kept.
//! - **Access still good is not given up, nor waited past.** It is asked for
//!   again ahead of its end, and a call waits [`AHEAD_WAIT`] for that and no
//!   longer; where it fails or another process is at it the access held serves
//!   until its last moments, the failure not tried again for
//!   [`AHEAD_AGAIN_SECONDS`]; and a file that still holds the token already
//!   exchanged is not sent again while it does.
//! - **What a program prints as access is kept in memory alone**, for
//!   [`PRINTED_KEPT_SECONDS`]: the program keeps it, and says nothing of when it
//!   runs out.
//!
//! Neither token is in any error, record, event or log line; each is scrubbed
//! from the host's log by value besides.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::inference::{CredentialSource, IdentityTokenSource, TokenCommand};
use oath_core::secret::Secret;
use oath_core::time::{Clock, Timestamp};
use oath_execution::account::{
    AccountKeyring, SignInLock, SignInRecord as _, SignInStore, StateDirectory, StoreError,
    TokenPlace,
};
use oath_execution::cloud_access::{
    CLOUD_ACCESS, CLOUD_ACCESS_VERSION, CloudAccess, CloudAccessRecord, digest_of, name_of,
};
use oath_execution::credential::remember_handed_out;
use oath_execution::reserved::ReservedDirectories;
use oath_execution::token_command::{self, COMMAND_WAIT, CommandError};
use oath_inference::credential::{TokenError, TokenSource};
use oath_inference::federation::{
    self, ExchangeError, Exchanged, Federation, MAX_IDENTITY_TOKEN_BYTES,
};
use oath_inference::http::HttpTransport;

use crate::sign_in::{self, unix_seconds};

/// How long access a program printed is used before the program is asked
/// again, in seconds.
///
/// **Provisional**: under the thirty seconds a client of Anthropic's leaves on
/// access it hands out, so none is used past its end, and long enough that a
/// turn's children and its quick calls run the program once.
pub const PRINTED_KEPT_SECONDS: i64 = 20;

/// How long a call that holds access still good waits for other to be had
/// ahead of its end, before it goes on with what it holds and leaves the
/// exchange to finish beside it.
///
/// **Provisional**: a cloud's command line and an exchange take a second or
/// two; five seconds covers a slow one, and is all a hung endpoint costs a call
/// that never needed it.
pub const AHEAD_WAIT: Duration = Duration::from_secs(5);

/// How long after other access could not be had ahead of time it is tried
/// again, in seconds, while the access held still serves.
///
/// **Provisional**: three tries in the time access is due and still good, where
/// each call would otherwise run the program and be refused in turn.
pub const AHEAD_AGAIN_SECONDS: i64 = 30;

/// How long access that ran out is kept, in seconds, before another
/// exchange forgets it: a day, the longest any lives.
const FORGET_AFTER_SECONDS: i64 = 24 * 60 * 60;

/// Where access is asked for, and the one endpoint it is sent to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// The token endpoint an identity token is sent to.
    pub token: String,
    /// The Messages endpoint a deployment with no key names.
    pub messages: String,
}

impl Endpoints {
    /// Anthropic's own.
    #[must_use]
    pub fn anthropic() -> Self {
        Self {
            token: federation::TOKEN_ENDPOINT.to_owned(),
            messages: oath_inference::anthropic::DEFAULT_ENDPOINT.to_owned(),
        }
    }

    /// The two under `base`: a test's server.
    #[must_use]
    pub fn under(base: &str) -> Self {
        Self {
            token: format!("{base}/v1/oauth/token"),
            messages: format!("{base}/v1/messages"),
        }
    }

    /// The host's: Anthropic's, or, in a build with the `test-issuer`
    /// feature, which no build serving a person has, a fake one's under
    /// `OATH_TEST_ISSUER`.
    fn host() -> Self {
        #[cfg(feature = "test-issuer")]
        if let Ok(base) = std::env::var("OATH_TEST_ISSUER") {
            return Self::under(&base);
        }
        Self::anthropic()
    }
}

/// What a host needs to be given access: where it is kept, how Anthropic is
/// reached, the clock, and the variables a person's program is given of.
#[derive(Clone)]
pub struct CloudIdentities {
    store: SignInStore,
    transport: Arc<dyn HttpTransport>,
    clock: Arc<dyn Clock>,
    endpoints: Endpoints,
    /// The host's own environment, where a test's is not given.
    environment: Option<Vec<(OsString, OsString)>>,
    wait: Duration,
    ahead: Duration,
    /// When other access was last not to be had ahead of time, by the name
    /// it is kept under.
    failed: Arc<std::sync::Mutex<std::collections::BTreeMap<String, i64>>>,
}

impl std::fmt::Debug for CloudIdentities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudIdentities")
            .field("store", &self.store)
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

impl CloudIdentities {
    /// Access kept in `state`, in `keyring` where it can be, asked for at
    /// `endpoints` over `transport`.
    #[must_use]
    pub fn new(
        state: StateDirectory,
        keyring: Arc<dyn AccountKeyring>,
        transport: Arc<dyn HttpTransport>,
        clock: Arc<dyn Clock>,
        endpoints: Endpoints,
    ) -> Self {
        Self {
            store: SignInStore::new(state, keyring, CLOUD_ACCESS),
            transport,
            clock,
            endpoints,
            environment: None,
            wait: COMMAND_WAIT,
            ahead: AHEAD_WAIT,
            failed: Arc::default(),
        }
    }

    /// The host's own: its state directory, the Secret Service, its HTTPS
    /// transport and the system clock.
    ///
    /// # Errors
    ///
    /// Says why: no state directory, or no certificate store.
    pub fn host() -> Result<Self, String> {
        let state = StateDirectory::host().map_err(|e| e.to_string())?;
        let transport = oath_inference::http::HyperTransport::new().map_err(|e| e.to_string())?;
        Ok(Self::new(
            state,
            crate::first_run::keyring(),
            Arc::new(transport),
            Arc::new(oath_core::time::SystemClock),
            Endpoints::host(),
        ))
    }

    /// The same, a person's program given its variables of `environment`
    /// rather than of the host's, and ended past `wait`: for a test, which
    /// never changes its process's environment.
    #[must_use]
    pub fn telling(mut self, environment: Vec<(OsString, OsString)>, wait: Duration) -> Self {
        self.environment = Some(environment);
        self.wait = wait;
        self
    }

    /// The same, a call that holds access still good waiting `ahead` for other
    /// rather than [`AHEAD_WAIT`]: for a test that cannot wait it out.
    #[must_use]
    pub const fn waiting_ahead(mut self, ahead: Duration) -> Self {
        self.ahead = ahead;
        self
    }

    fn failures(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<String, i64>> {
        self.failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Where the access is kept.
    #[must_use]
    pub const fn store(&self) -> &SignInStore {
        &self.store
    }

    /// Where it is asked for and sent.
    #[must_use]
    pub const fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    /// The access the binding `binding` names by `source`.
    ///
    /// # Errors
    ///
    /// Says why, for a source that is no cloud identity's.
    pub fn of(&self, binding: &str, source: &CredentialSource) -> Result<CloudIdentity, String> {
        let way = match source {
            CredentialSource::AnthropicFederation {
                organization,
                rule,
                service_account,
                workspace,
                identity,
            } => Way::Exchanged {
                name: name_of(source).map_err(|e| e.to_string())?,
                federation: Federation {
                    organization: organization.clone(),
                    rule: rule.clone(),
                    service_account: service_account.clone(),
                    workspace: workspace.clone(),
                },
                identity: identity.clone(),
            },
            CredentialSource::AccessCommand(command) => Way::Printed {
                command: command.clone(),
                kept: Arc::default(),
            },
            _ => return Err("the binding is read from a key or a sign-in".to_owned()),
        };
        Ok(CloudIdentity {
            host: self.clone(),
            binding: binding.to_owned(),
            way,
        })
    }

    /// What is known of the access `source` names, in words, asking for
    /// nothing and running nothing.
    #[must_use]
    pub fn state(&self, source: &CredentialSource) -> String {
        match source {
            CredentialSource::AccessCommand(command) => format!(
                "access printed by `{}`{}",
                command.command.first().map_or("", String::as_str),
                absence(missing_from(source))
            ),
            CredentialSource::AnthropicFederation { rule, identity, .. } => {
                let kept = name_of(source)
                    .ok()
                    .and_then(|name| self.store.read::<CloudAccessRecord>(&name).ok().flatten())
                    .filter(|record| record.usable(unix_seconds(self.clock.now())))
                    .and_then(|record| record.access_expires_at)
                    .map_or_else(
                        || "no access held, exchanged at the next call".to_owned(),
                        |at| format!("access held until {}", moment(at)),
                    );
                format!(
                    "workload identity, rule {rule}, {kept}{}",
                    absence(missing(identity))
                )
            }
            _ => "no cloud identity".to_owned(),
        }
    }
}

/// `why`, as what follows a state.
fn absence(why: Option<String>) -> String {
    why.map_or_else(String::new, |why| format!("; {why}"))
}

/// `at`, Unix seconds, as a person reads it: `2001-02-03 13:00 UTC`.
fn moment(at: i64) -> String {
    Timestamp::from_unix_nanos(i128::from(at) * 1_000_000_000).map_or_else(
        |_| "an unknown time".to_owned(),
        |at| {
            let text: String = at.to_rfc3339().chars().take(16).collect();
            format!("{} UTC", text.replace('T', " "))
        },
    )
}

/// Why the identity token could not be had from `identity`, as far as can be
/// told without reading the one or running the other.
#[must_use]
pub fn missing(identity: &IdentityTokenSource) -> Option<String> {
    match identity {
        IdentityTokenSource::Command(command) => {
            token_command::check(command).err().map(|e| e.to_string())
        }
        IdentityTokenSource::File { path } => match std::fs::metadata(path) {
            Ok(found) if found.is_file() => None,
            Ok(_) => Some(format!("{path} is not a file")),
            Err(error) => Some(format!("{path} cannot be read ({error})")),
        },
    }
}

/// As [`missing`], for a binding's `source`; `None` for one that is no cloud
/// identity's.
#[must_use]
pub fn missing_from(source: &CredentialSource) -> Option<String> {
    match source {
        CredentialSource::AnthropicFederation { identity, .. } => missing(identity),
        CredentialSource::AccessCommand(command) => {
            token_command::check(command).err().map(|e| e.to_string())
        }
        _ => None,
    }
}

/// `reserved`, with the files the cloud identities `directories` declare come
/// from: each program run for one, where a bare name is found among them; each
/// absolute path it is given, a flag's value among them, a script an interpreter runs or
/// a folder it runs from, there yet or not; and each file an identity token is
/// read from. No session works in a folder that holds one, where its agent
/// could write what the host then runs outside every sandbox, or read what
/// makes it the person.
#[must_use]
pub fn reserving_sources(
    mut reserved: ReservedDirectories,
    directories: &oath_extensions::ExtensionDirectories,
) -> ReservedDirectories {
    for binding in oath_extensions::discover_credentials(directories)
        .credentials
        .bindings
    {
        for source in &binding.storage_ref {
            let command = match source {
                CredentialSource::AccessCommand(command)
                | CredentialSource::AnthropicFederation {
                    identity: IdentityTokenSource::Command(command),
                    ..
                } => command,
                CredentialSource::AnthropicFederation {
                    identity: IdentityTokenSource::File { path },
                    ..
                } => {
                    reserved = reserved.reserving_secret(
                        Path::new(path),
                        &format!("the identity token of credential `{}`", binding.name),
                    );
                    continue;
                }
                _ => continue,
            };
            let what = format!("what the host runs for credential `{}`", binding.name);
            // A bare name's program is the system's by where it is looked for,
            // and may be a link to one of the person's own.
            if let Ok(program) = token_command::check(command) {
                reserved = reserved.reserving_program(&program, &what);
            }
            for path in paths_given(command) {
                // The root, the home or what holds it is no script, and
                // reserving one would leave no folder to work in.
                let everything = path.parent().is_none()
                    || reserved.homes().iter().any(|home| {
                        oath_execution::reserved::canonical(&path)
                            .is_some_and(|path| home.starts_with(path))
                    });
                if !everything {
                    reserved = reserved.reserving_program(&path, &what);
                }
            }
        }
    }
    reserved
}

/// Every absolute path among `command`'s words: a word that is one, its program
/// among them, or a flag's value written after its `=`.
fn paths_given(command: &TokenCommand) -> Vec<PathBuf> {
    command
        .command
        .iter()
        .filter_map(|word| {
            if word.starts_with('/') {
                return Some(PathBuf::from(word));
            }
            let (_, value) = word.split_once('=')?;
            value.starts_with('/').then(|| PathBuf::from(value))
        })
        .collect()
}

/// How a [`CloudIdentity`] is given access.
#[derive(Clone)]
enum Way {
    /// An identity token is exchanged for it.
    Exchanged {
        /// The name it is kept under.
        name: String,
        /// Whom it is for.
        federation: Federation,
        /// Where the identity token comes from.
        identity: IdentityTokenSource,
    },
    /// A program prints it.
    Printed {
        /// The program.
        command: TokenCommand,
        /// What it last printed, and when, held while it runs so that one
        /// run serves every call that waits.
        kept: Arc<tokio::sync::Mutex<Option<(i64, Secret)>>>,
    },
}

/// One binding's access, as its deployment's adapter asks for it.
#[derive(Clone)]
pub struct CloudIdentity {
    host: CloudIdentities,
    binding: String,
    way: Way,
}

impl std::fmt::Debug for CloudIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudIdentity")
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

/// `secret` again.
fn again(secret: &Secret) -> Secret {
    Secret::new(secret.expose_to_send().to_owned())
}

/// What is held of an identity's access.
#[derive(Default)]
struct Held {
    record: Option<CloudAccessRecord>,
    access: Option<Secret>,
}

impl Held {
    /// The access, where the record says it holds at `now` as `test` asks.
    fn when(&self, test: impl FnOnce(&CloudAccessRecord) -> bool) -> Option<Secret> {
        let (record, access) = (self.record.as_ref()?, self.access.as_ref()?);
        test(record).then(|| again(access))
    }
}

impl CloudIdentity {
    fn now(&self) -> i64 {
        unix_seconds(self.host.clock.now())
    }

    /// A person puts `why` right.
    fn wrong(&self, why: impl std::fmt::Display) -> TokenError {
        TokenError::SignedOut(format!("credential binding {}: {why}", self.binding))
    }

    /// `why` may pass.
    fn later(&self, why: impl std::fmt::Display) -> TokenError {
        TokenError::Unavailable(format!("credential binding {}: {why}", self.binding))
    }

    fn kept_error(&self, error: &StoreError) -> TokenError {
        match error {
            StoreError::Busy(_) => {
                self.later("another process is exchanging its identity token; try again")
            }
            other => self.wrong(other),
        }
    }

    /// What is held under `name`. Access that cannot be read back, its
    /// keyring gone or its record another build's, is none held: another
    /// exchange replaces it. Files that are not the person's alone are
    /// refused.
    async fn held(&self, name: &str) -> Result<Held, TokenError> {
        let store = self.host.store.clone();
        let named = name.to_owned();
        tokio::task::spawn_blocking(move || {
            let record: CloudAccessRecord = match store.read(&named) {
                Ok(Some(record)) => record,
                Ok(None) | Err(StoreError::Malformed(..)) => return Ok(Held::default()),
                Err(error) => return Err(error),
            };
            let access = match store.read_tokens::<CloudAccessRecord, CloudAccess>(&record) {
                Ok(access) => Some(access.0),
                Err(StoreError::Unsafe(path, why)) => return Err(StoreError::Unsafe(path, why)),
                Err(error) => {
                    tracing::debug!(%error, "no access held can be read; it is asked for again");
                    None
                }
            };
            Ok(Held {
                record: Some(record),
                access,
            })
        })
        .await
        .map_err(|e| self.later(e))?
        .map_err(|e| self.kept_error(&e))
    }

    /// Exchange an identity token for access, under the identity's `lock`,
    /// held until what it gives is written.
    async fn renew(
        &self,
        lock: SignInLock,
        name: &str,
        federation: &Federation,
        identity: &IdentityTokenSource,
    ) -> Result<Secret, TokenError> {
        let held = self.held(name).await?;
        let now = self.now();
        if let Some(access) = held.when(|record| !record.due(now)) {
            // Another process or deployment made the exchange meanwhile.
            return Ok(access);
        }
        let still = held.when(|record| record.usable(now));
        let given = self
            .exchange(name, federation, identity, &held, still.is_some())
            .await;
        drop(lock);
        match (given, still) {
            (Ok(Some(access)), _) | (Ok(None), Some(access)) => {
                self.host.failures().remove(name);
                Ok(access)
            }
            (Err(error), _) => {
                self.host.failures().insert(name.to_owned(), self.now());
                Err(error)
            }
            (Ok(None), None) => Err(self.wrong("no access could be had")),
        }
    }

    /// Other access than what is `held`, which is due and still good: waited
    /// for moments, and what is held where it is not had by then, while it
    /// still serves.
    async fn renew_ahead(
        &self,
        name: &str,
        federation: &Federation,
        identity: &IdentityTokenSource,
        held: &Held,
    ) -> Result<Secret, TokenError> {
        let failed = self.host.failures().get(name).copied();
        let lately = failed
            .is_some_and(|at| (at..at.saturating_add(AHEAD_AGAIN_SECONDS)).contains(&self.now()));
        let error = if lately {
            None
        } else {
            let (this, name) = (self.clone(), name.to_owned());
            let (federation, identity) = (federation.clone(), identity.clone());
            let renewing = sign_in::to_its_end(async move {
                let store = &this.host.store;
                match sign_in::hold_within(store, &name, Duration::ZERO).await {
                    Ok(lock) => this
                        .renew(lock, &name, &federation, &identity)
                        .await
                        .map(Some),
                    // Another call, deployment or process is at it already.
                    Err(StoreError::Busy(_)) => Ok(None),
                    Err(error) => Err(this.kept_error(&error)),
                }
            });
            match tokio::time::timeout(self.host.ahead, renewing).await {
                Ok(Ok(Ok(Some(access)))) => return Ok(access),
                Ok(Ok(Err(error))) => Some(error),
                Ok(Err(why)) => Some(self.later(why)),
                // Not waited for, it goes on, and a later call finds what it
                // was given.
                Ok(Ok(Ok(None))) | Err(_) => None,
            }
        };
        if let Some(error) = &error {
            tracing::warn!(binding = %self.binding, %error,
                "no new access could be had ahead of time; the access held serves meanwhile");
        }
        // Judged again: the wait may have outlasted it.
        let now = self.now();
        held.when(|record| record.usable(now)).ok_or_else(|| {
            error.unwrap_or_else(|| self.later("its access ran out while other was asked for"))
        })
    }

    /// Exchange an identity token and keep what it gives; `None`, sending
    /// nothing, where the token is the one the access held was given for and
    /// that access `serves` still.
    async fn exchange(
        &self,
        name: &str,
        federation: &Federation,
        identity: &IdentityTokenSource,
        held: &Held,
        serves: bool,
    ) -> Result<Option<Secret>, TokenError> {
        let token = self.identity_token(identity).await?;
        remember_handed_out(&token);
        let digest = digest_of(&token);
        let spent = held
            .record
            .as_ref()
            .is_some_and(|record| record.identity == digest);
        if spent && serves {
            tracing::debug!(binding = %self.binding,
                "the identity token is the one already exchanged; the access held serves");
            return Ok(None);
        }
        let Exchanged { access, expires_in } = federation::exchange(
            self.host.transport.as_ref(),
            &self.host.endpoints.token,
            federation,
            &token,
        )
        .await
        .map_err(|error| match error {
            ExchangeError::Refused => {
                self.wrong(format!("{error}{}", hint(federation, identity, spent)))
            }
            ExchangeError::Invalid(_) => self.wrong(error),
            ExchangeError::Unavailable(_) => self.later(error),
        })?;
        remember_handed_out(&access);
        // The identity token is spent; until the access is written, what it
        // bought is held by this process alone.
        oath_core::failpoint!("cloud_identity.exchanged");
        let now = self.host.clock.now();
        let given_at = unix_seconds(now);
        let record = CloudAccessRecord {
            schema_version: CLOUD_ACCESS_VERSION,
            name: name.to_owned(),
            organization: federation.organization.clone(),
            rule: federation.rule.clone(),
            identity: digest,
            given_at,
            access_expires_at: Some(
                given_at.saturating_add(i64::try_from(expires_in).unwrap_or(i64::MAX)),
            ),
            saved_at: now.to_rfc3339(),
            tokens: None,
        };
        let store = self.host.store.clone();
        let kept = again(&access);
        let saved = tokio::task::spawn_blocking(move || keep(&store, record, &kept, given_at))
            .await
            .map_err(|e| e.to_string())
            .and_then(|saved| saved.map_err(|e| e.to_string()));
        if let Err(error) = saved {
            // It serves this call all the same; the next asks again.
            tracing::warn!(binding = %self.binding, %error,
                "the access given could not be kept");
        }
        Ok(Some(access))
    }

    /// An identity token, from where the binding says.
    async fn identity_token(&self, identity: &IdentityTokenSource) -> Result<Secret, TokenError> {
        let (token, from) = match identity {
            IdentityTokenSource::File { path } => {
                let named = path.clone();
                let held = tokio::task::spawn_blocking(move || {
                    token_command::read_file(Path::new(&named))
                })
                .await
                .map_err(|e| self.later(e))?
                .map_err(|why| self.wrong(format!("its identity token's file, {path}, {why}")))?;
                (held, path.as_str())
            }
            IdentityTokenSource::Command(command) => (
                self.printed(command).await?,
                command.command.first().map_or("", String::as_str),
            ),
        };
        if !is_jwt(token.expose_to_send()) {
            return Err(self.wrong(format!(
                "`{from}` gives no identity token: one is a JWT, three parts joined by full stops, \
                 at most 16 KiB"
            )));
        }
        Ok(token)
    }

    /// What `command` prints.
    async fn printed(&self, command: &TokenCommand) -> Result<Secret, TokenError> {
        let environment = match &self.host.environment {
            Some(given) => token_command::environment(command, given.clone()),
            None => token_command::environment(command, std::env::vars_os()),
        };
        token_command::run(command, environment, self.host.wait)
            .await
            .map_err(|error| match error {
                CommandError::Failed(why) => self.wrong(why),
                CommandError::OutOfTime(why) => self.later(why),
            })
    }

    /// The access `command` prints, or printed moments ago.
    async fn printed_access(
        &self,
        command: &TokenCommand,
        kept: &tokio::sync::Mutex<Option<(i64, Secret)>>,
    ) -> Result<Secret, TokenError> {
        let mut kept = kept.lock().await;
        let now = self.now();
        if let Some((at, access)) = kept.as_ref()
            && (*at..at.saturating_add(PRINTED_KEPT_SECONDS)).contains(&now)
        {
            return Ok(again(access));
        }
        *kept = None;
        let access = self.printed(command).await?;
        remember_handed_out(&access);
        *kept = Some((self.now(), again(&access)));
        Ok(access)
    }

    /// Current access, whatever asks for it running to its end though the
    /// caller stops waiting.
    async fn current(&self) -> Result<Secret, TokenError> {
        let this = self.clone();
        match &self.way {
            Way::Exchanged {
                name,
                federation,
                identity,
            } => {
                let held = self.held(name).await?;
                let now = self.now();
                let access = if let Some(access) = held.when(|record| !record.due(now)) {
                    access
                } else if held.when(|record| record.usable(now)).is_some() {
                    self.renew_ahead(name, federation, identity, &held).await?
                } else {
                    let (name, federation, identity) =
                        (name.clone(), federation.clone(), identity.clone());
                    sign_in::to_its_end(async move {
                        let lock = sign_in::hold(&this.host.store, &name)
                            .await
                            .map_err(|e| this.kept_error(&e))?;
                        this.renew(lock, &name, &federation, &identity).await
                    })
                    .await
                    .map_err(|why| self.later(why))??
                };
                remember_handed_out(&access);
                Ok(access)
            }
            Way::Printed { command, kept } => {
                let (command, kept) = (command.clone(), Arc::clone(kept));
                sign_in::to_its_end(async move { this.printed_access(&command, &kept).await })
                    .await
                    .map_err(|why| self.later(why))?
            }
        }
    }
}

/// What a person may look at first when an identity token was refused, which
/// the endpoint says nothing of.
fn hint(federation: &Federation, identity: &IdentityTokenSource, spent: bool) -> String {
    let mut out = String::new();
    if spent {
        out.push_str(
            "; it is the one already exchanged, and one that names itself (`jti`) is exchanged \
             once, so ",
        );
        out.push_str(match identity {
            IdentityTokenSource::File { path: _ } => {
                "its file must be given another before the access runs out"
            }
            IdentityTokenSource::Command(_) => "its command must print another each time",
        });
    }
    if federation.workspace.is_none() {
        out.push_str("; a rule that covers more than one workspace needs `workspace` named");
    }
    out
}

/// Keep `access` as `record` says, and forget what ran out a day before `now`
/// under any other name: an identity a person no longer names.
fn keep(
    store: &SignInStore,
    mut record: CloudAccessRecord,
    access: &Secret,
    now: i64,
) -> Result<(), StoreError> {
    let name = record.name.clone();
    store.save_anywhere(&mut record, access, TokenPlace::Keyring)?;
    for old in store.list::<CloudAccessRecord>().unwrap_or_default() {
        let gone = old
            .access_expires_at()
            .is_none_or(|at| at < now.saturating_sub(FORGET_AFTER_SECONDS));
        // One another process holds is in use.
        if old.name != name
            && gone
            && let Ok(_lock) = store.lock(&old.name, Duration::ZERO)
            && let Err(error) = store.forget::<CloudAccessRecord>(&old.name)
        {
            tracing::debug!(%error, "access that ran out could not be forgotten");
        }
    }
    Ok(())
}

/// Whether `text` has a JWT's shape: three parts of base64url.
fn is_jwt(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    text.len() <= MAX_IDENTITY_TOKEN_BYTES
        && parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[async_trait::async_trait]
impl TokenSource for CloudIdentity {
    fn account(&self) -> &str {
        &self.binding
    }

    async fn access(&self) -> Result<Secret, TokenError> {
        self.current().await
    }

    async fn refused(&self, access: &Secret) {
        match &self.way {
            Way::Exchanged { name, .. } => {
                if let Err(error) = sign_in::mark_refused::<CloudAccessRecord, CloudAccess>(
                    &self.host.store,
                    name,
                    again(access),
                    self.now(),
                )
                .await
                {
                    tracing::warn!(binding = %self.binding, %error,
                        "refused access could not be marked, so it may be sent again");
                }
            }
            Way::Printed { kept, .. } => {
                let mut kept = kept.lock().await;
                if kept
                    .as_ref()
                    .is_some_and(|(_, held)| held.expose_to_send() == access.expose_to_send())
                {
                    *kept = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
