//! A person's sign-in to a remote MCP server, and the session the host
//! keeps for it.
//!
//! This joins the shared OAuth client, `oath_inference::oauth` and its
//! [`discovery`], to the place sessions
//! are kept, `oath_execution::oauth_session`, through what every sign-in
//! does alike, [`crate::sign_in`]:
//!
//! - [`sign_in`] discovers the server's authorization server, uses a
//!   configured client or registers one (reusing a registration and its
//!   port), shows the person what they are about to allow before a browser
//!   opens, asks with PKCE and the server's resource indicator, and keeps
//!   the session once every check holds;
//! - [`McpSession`] is the session's token source: the access token read
//!   at each request, renewed under the session's lock five minutes before
//!   it expires or when the server refuses it, the resource indicator in
//!   every token request, so two processes never spend one rotated refresh
//!   token;
//! - [`sign_out`] revokes the refresh token where the server offers
//!   revocation and forgets the session here either way;
//! - [`state`] says, for `oath extension list`, whether an integration is
//!   signed in, its scopes and expiry, never a token.
//!
//! The access token is sent to the integration's URL alone, by the MCP
//! gateway; the refresh token to the token and revocation endpoints alone;
//! no token reaches a metadata document, the authorization endpoint, an
//! event, a log or an error.

use std::sync::Arc;

use oath_core::ids::ExtensionId;
use oath_core::inference::{CredentialBinding, CredentialSource, CredentialType};
use oath_core::secret::Secret;
use oath_core::time::Clock;
use oath_execution::account::{SignInStore, StoreError, TokenPlace};
use oath_execution::oauth_session::{
    ClientMethod, MCP_SESSION_VERSION, MCP_SESSIONS, McpSessionRecord, McpSessionTokens,
};
use oath_extensions::mcp::auth::SignInReason;
use oath_inference::http::{HttpTransport, Reach};
use oath_inference::oauth::discovery::{self, Discovered, DiscoveryError, RegisteredMethod};
use oath_inference::oauth::{
    self, Attempt, AuthorizationRequest, AuthorizationServer, Callback, RefreshError, SignInError,
    Standard,
};

use crate::sign_in::{self as shared, RENEW_BEFORE_SECONDS, ReadAgain, SIGN_IN_WAIT, unix_seconds};

/// A fake protected resource and authorization server, for the command
/// line's tests alone.
#[cfg(feature = "test-issuer")]
pub use oath_inference::oauth::testing;

/// A keyring held in memory, for [`McpSessions::in_memory`].
#[cfg(feature = "test-issuer")]
#[derive(Debug, Default)]
struct MemoryKeyring(std::sync::Mutex<std::collections::BTreeMap<(String, String), String>>);

#[cfg(feature = "test-issuer")]
impl oath_execution::credential::Keyring for MemoryKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
        Ok(self
            .0
            .lock()
            .map_err(|e| e.to_string())?
            .get(&(service.to_owned(), account.to_owned()))
            .cloned()
            .map(Secret::new))
    }
}

#[cfg(feature = "test-issuer")]
impl oath_execution::account::AccountKeyring for MemoryKeyring {
    fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String> {
        self.0.lock().map_err(|e| e.to_string())?.insert(
            (service.to_owned(), account.to_owned()),
            material.expose_to_send().to_owned(),
        );
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), String> {
        self.0
            .lock()
            .map_err(|e| e.to_string())?
            .remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

/// The path a browser comes back.
pub const CALLBACK_PATH: &str = "/callback";

/// The host's MCP sessions: where they are kept, how their servers are
/// reached, and the clock their expiry is read by.
#[derive(Clone)]
pub struct McpSessions {
    store: SignInStore,
    transport: Arc<dyn HttpTransport>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for McpSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpSessions")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl McpSessions {
    /// Sessions kept in `state`, their tokens in `keyring` where kept
    /// there, their servers reached over `transport`.
    #[must_use]
    pub fn new(
        state: oath_execution::account::StateDirectory,
        keyring: Arc<dyn oath_execution::account::AccountKeyring>,
        transport: Arc<dyn HttpTransport>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store: SignInStore::new(state, keyring, MCP_SESSIONS),
            transport,
            clock,
        }
    }

    /// Sessions kept in `state`, their tokens in `keyring` where kept
    /// there, their servers reached over the host's own HTTPS transport: a
    /// host's own, or another's kept in a directory of its own.
    ///
    /// # Errors
    ///
    /// Says why: no certificate store.
    pub fn over_https(
        state: oath_execution::account::StateDirectory,
        keyring: Arc<dyn oath_execution::account::AccountKeyring>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        let transport = oath_inference::http::HyperTransport::new().map_err(|e| e.to_string())?;
        Ok(Self::new(state, keyring, Arc::new(transport), clock))
    }

    /// Sessions kept under `state_root` with their tokens in a keyring held
    /// in this process's memory, never the person's, over HTTPS and the
    /// system clock: for another crate's tests of a host that signs in
    /// (the extensions and MCP acceptance), and never in a build that serves a
    /// person.
    ///
    /// # Errors
    ///
    /// Says why: no certificate store.
    #[cfg(feature = "test-issuer")]
    pub fn in_memory(state_root: std::path::PathBuf) -> Result<Self, String> {
        Self::over_https(
            oath_execution::account::StateDirectory::at(state_root),
            Arc::new(MemoryKeyring::default()),
            Arc::new(oath_core::time::SystemClock),
        )
    }

    /// The host's own: its state directory, the Secret Service, its HTTPS
    /// transport and the system clock.
    ///
    /// # Errors
    ///
    /// Says why: no state directory, or no certificate store.
    pub fn host() -> Result<Self, String> {
        let state = oath_execution::account::StateDirectory::host().map_err(|e| e.to_string())?;
        let transport = oath_inference::http::HyperTransport::new().map_err(|e| e.to_string())?;
        Ok(Self::new(
            state,
            Arc::new(oath_execution::credential::SecretServiceKeyring::new()),
            Arc::new(transport),
            Arc::new(oath_core::time::SystemClock),
        ))
    }

    /// The shared store beneath them.
    #[must_use]
    pub const fn store(&self) -> &SignInStore {
        &self.store
    }

    /// Every session record kept, valid or not, by extension.
    ///
    /// # Errors
    ///
    /// As [`SignInStore::list`].
    pub fn records(&self) -> Result<Vec<McpSessionRecord>, StoreError> {
        self.store.list()
    }
}

/// The host's sessions, found when first needed and shared by every holder:
/// the host's own unless a runtime was given its own, as a test's is. The
/// state directory is read only when an integration's binding is `OAUTH`.
pub type SessionsSlot = Arc<std::sync::OnceLock<Result<McpSessions, String>>>;

/// A slot holding `sessions`, or the host's when first needed if `None`.
#[must_use]
pub fn slot(sessions: Option<McpSessions>) -> SessionsSlot {
    let slot = SessionsSlot::default();
    if let Some(sessions) = sessions {
        let _ = slot.set(Ok(sessions));
    }
    slot
}

/// The sessions in `slot`.
///
/// # Errors
///
/// Says why the host's could not be had.
pub fn sessions_of(slot: &SessionsSlot) -> Result<McpSessions, String> {
    slot.get_or_init(McpSessions::host).clone()
}

/// What an integration's configuration says of its sign-in: its identity,
/// its URL, and what its `OAUTH` binding names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpTarget {
    /// The integration's extension, which its session is kept under.
    pub extension_id: ExtensionId,
    /// Its configured name.
    pub integration: String,
    /// Its URL, as configured.
    pub url: String,
    /// The authorization server its binding names.
    pub issuer: Option<String>,
    /// The client its binding names.
    pub client_id: Option<String>,
    /// The port its binding names.
    pub redirect_port: Option<u16>,
    /// The scopes its binding names.
    pub scopes: Vec<String>,
}

impl McpTarget {
    /// The target of `integration` at `url`, the extension `extension_id`,
    /// whose binding is `binding`: an `OAUTH` binding of that integration.
    ///
    /// # Errors
    ///
    /// Says why `binding` is not one.
    pub fn of(
        extension_id: ExtensionId,
        integration: &str,
        url: &str,
        binding: &CredentialBinding,
    ) -> Result<Self, String> {
        if binding.credential_type != CredentialType::OAuth {
            return Err(format!(
                "integration {integration}'s credential binding {} is not an OAUTH binding; \
                 only an OAUTH binding signs in",
                binding.name
            ));
        }
        let [
            CredentialSource::OAuthSession {
                integration: of,
                issuer,
                client_id,
                redirect_port,
                scopes,
            },
        ] = binding.storage_ref.as_slice()
        else {
            return Err(format!(
                "credential binding {} names no OAuth session",
                binding.name
            ));
        };
        if of != integration || binding.provider_or_integration != integration {
            return Err(format!(
                "credential binding {} is not integration {integration}'s",
                binding.name
            ));
        }
        Ok(Self {
            extension_id,
            integration: integration.to_owned(),
            url: url.to_owned(),
            issuer: issuer.clone(),
            client_id: client_id.clone(),
            redirect_port: *redirect_port,
            scopes: scopes.clone(),
        })
    }

    fn name(&self) -> String {
        self.extension_id.to_string()
    }

    /// The resource its tokens are for: its URL in canonical form.
    ///
    /// # Errors
    ///
    /// Says why its URL is not a resource's.
    pub fn resource(&self) -> Result<String, String> {
        discovery::canonical_resource(&self.url).map_err(|e| e.to_string())
    }

    fn sign_in_again(&self) -> String {
        format!("sign in with `oath extension login {}`", self.integration)
    }
}

/// What a person is shown before a browser opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consent {
    /// The integration.
    pub integration: String,
    /// Its URL: where the host will act as them.
    pub url: String,
    /// The authorization server they sign in at.
    pub issuer: String,
    /// Where their browser is sent to sign in: the authorization server's
    /// authorization endpoint.
    pub authorization_endpoint: String,
    /// Where the code is exchanged and access renewed: its token endpoint.
    pub token_endpoint: String,
    /// The scopes asked for; none asks for the server's default.
    pub scopes: Vec<String>,
}

impl Consent {
    /// What a person is told, in a few lines: the integration, the issuer,
    /// the host their browser opens and the host the code is exchanged at,
    /// each said plainly when it is not on the issuer's own origin, the
    /// scopes, and that the host acts as them there. An endpoint off the
    /// issuer's origin is named rather than refused, since honest issuers
    /// keep their endpoints on other origins; the person opens the browser,
    /// and is told before they do.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let not_the_issuers = |url: &str| {
            if discovery::same_origin(url, &self.issuer) {
                ""
            } else {
                ", which is not the issuer's address"
            }
        };
        vec![
            format!(
                "Signing in to integration {} at {}.",
                self.integration, self.url
            ),
            format!("You sign in at {}.", self.issuer),
            format!(
                "Your browser opens {}{}. The code is exchanged at {}{}.",
                discovery::shown_host(&self.authorization_endpoint),
                not_the_issuers(&self.authorization_endpoint),
                discovery::shown_host(&self.token_endpoint),
                not_the_issuers(&self.token_endpoint),
            ),
            if self.scopes.is_empty() {
                "No scopes are asked for: the server grants its default.".to_owned()
            } else {
                format!("Asking for: {}.", self.scopes.join(" "))
            },
            "While it is signed in, oath-agent acts as you at that server whenever an agent's \
             call to it is authorized."
                .to_owned(),
        ]
    }
}

/// Why a sign-in did not complete. Never carries a token, a code or a
/// client secret.
#[derive(Debug, thiserror::Error)]
pub enum McpSignInError {
    /// The configuration cannot sign in.
    #[error("{0}")]
    Configuration(String),
    /// Discovery or registration refused or failed.
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    /// A step of the protocol failed.
    #[error(transparent)]
    Protocol(#[from] SignInError),
    /// The session could not be kept or read.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The loopback listener failed.
    #[error("the sign-in's listener failed: {0}")]
    Listener(std::io::Error),
    /// The configured client's port is taken.
    #[error(
        "port {0}, which the configured client's redirect names, is in use; free it and sign in again"
    )]
    PortTaken(u16),
    /// No callback came in time.
    #[error("no sign-in came back within {} minutes", SIGN_IN_WAIT.as_secs() / 60)]
    TimedOut,
}

/// What a sign-in kept.
#[derive(Debug, Clone)]
pub struct McpSignedIn {
    /// The session's record.
    pub record: McpSessionRecord,
    /// Whether this was the integration's first sign-in on this host.
    pub first: bool,
    /// Whether it signed in as another account than the integration's last
    /// sign-in recorded, or where either names none ([`account_changed`]).
    pub account_changed: bool,
    /// What its commit withdrew for the change of account, once committed
    /// ([`crate::extensions::ExtensionHost::sign_in_integration`]); `None`
    /// when the account did not change.
    pub withdrawn: Option<Withdrawn>,
}

/// What a sign-in as another account withdrew: every standing answer a person
/// gave for the integration and every active grant a person gave for it; and
/// the policy files whose rules for it still apply, since a file is the
/// person's own and is never touched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Withdrawn {
    /// How many standing answers, user-layer rules a person's answer made,
    /// were revoked.
    pub rules: u32,
    /// How many active grants a person gave for it, a task's, a session's
    /// or one held for a call, were revoked.
    pub grants: u32,
    /// Each policy file holding an `ALLOW` rule for the integration, which
    /// still applies.
    pub kept_files: Vec<String>,
}

impl Withdrawn {
    /// What a person is told of it, in a few lines, for `integration`.
    #[must_use]
    pub fn lines(&self, integration: &str) -> Vec<String> {
        let mut lines = vec![format!(
            "Integration {integration} was signed in as another account than before, or the \
             server does not say who is signed in, so every answer you gave for it was \
             withdrawn: {} standing answer(s) and {} grant(s). Its calls are asked about again.",
            self.rules, self.grants
        )];
        for file in &self.kept_files {
            lines.push(format!(
                "A rule for it in your policy file {file} still applies; edit that file to \
                 withdraw it."
            ));
        }
        lines
    }
}

/// The account a sign-in names, from its ID token's `issuer` and `subject`:
/// a digest of the two, domain-separated and each part length-prefixed, so
/// the record never holds the subject itself. Never shown or sent.
#[must_use]
pub fn account_of(issuer: &str, subject: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"oath.mcp.account.v1\0");
    for part in [issuer, subject] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    oath_core::artifact::ContentDigest::new(
        oath_core::artifact::DigestAlgorithm::Blake3,
        hasher.finalize().as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes")
    .to_string()
}

/// Whether a sign-in naming `now` changes the account of the integration
/// whose last record is `last`: never at a first sign-in, which has no record;
/// otherwise whenever the two differ or either is unknown, the server naming no
/// account. This fails closed: a server that does not say who is
/// signed in cannot say it is the same person.
#[must_use]
pub fn account_changed(last: Option<&McpSessionRecord>, now: Option<&str>) -> bool {
    match last {
        None => false,
        Some(last) => match (last.account.as_deref(), now) {
            (Some(before), Some(now)) => before != now,
            _ => true,
        },
    }
}

/// What signing in asks beside the integration: where the tokens go, and,
/// for a sign-in a server's challenge prompted, its `resource_metadata` and
/// the scopes it asked for.
#[derive(Debug, Clone)]
pub struct SignInRequest {
    /// Where the tokens go first; the file when the keyring cannot be used.
    pub place: TokenPlace,
    /// A `401`'s `resource_metadata`.
    pub resource_metadata: Option<String>,
    /// A challenge's scopes, asked for when the binding names none.
    pub challenge_scopes: Vec<String>,
}

impl SignInRequest {
    /// A sign-in no challenge prompted, its tokens going first to `place`.
    #[must_use]
    pub const fn at(place: TokenPlace) -> Self {
        Self {
            place,
            resource_metadata: None,
            challenge_scopes: Vec::new(),
        }
    }
}

/// The reach of the host's requests for an integration at `url`: public
/// addresses, and the local classes its own URL is.
async fn reach_for(url: &str) -> Result<Reach, String> {
    let also = oath_inference::http::classes_of(url)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Reach::Public { also })
}

fn method_of(method: RegisteredMethod) -> ClientMethod {
    match method {
        RegisteredMethod::None => ClientMethod::None,
        RegisteredMethod::SecretPost => ClientMethod::ClientSecretPost,
        RegisteredMethod::SecretBasic => ClientMethod::ClientSecretBasic,
    }
}

fn registered_method(method: ClientMethod) -> RegisteredMethod {
    match method {
        ClientMethod::None => RegisteredMethod::None,
        ClientMethod::ClientSecretPost => RegisteredMethod::SecretPost,
        ClientMethod::ClientSecretBasic => RegisteredMethod::SecretBasic,
    }
}

/// The record's server, every request to it held to `reach`.
fn server_of(record: &McpSessionRecord, reach: Reach) -> AuthorizationServer {
    AuthorizationServer {
        issuer: record.issuer.clone(),
        authorization_endpoint: record.authorization_endpoint.clone(),
        token_endpoint: record.token_endpoint.clone(),
        revocation_endpoint: record.revocation_endpoint.clone(),
        jwks_uri: record.jwks_uri.clone(),
        reach,
        // A kept session renews and revokes; no callback comes to it.
        iss_in_callback: false,
    }
}

/// How the sign-in's client is had.
enum ClientPlan {
    /// The person configured it.
    Configured(String),
    /// A registration kept from an earlier sign-in, at its port.
    Reuse {
        id: String,
        method: RegisteredMethod,
        secret: Option<Secret>,
        port: u16,
    },
    /// To be registered.
    Register,
}

/// Forget the client the host registered for `name`'s session, which its
/// authorization server refused as `invalid_client`: the record is kept,
/// signed out, and the next sign-in registers a client again rather than
/// offering one the server no longer knows (RFC 7591). A client the person
/// configured is theirs, and kept. The caller holds the session's lock. Only
/// `client_id`'s, and only while the session is signed out: a sign-in since
/// registered another, or still holds tokens, whose renewal is what tells.
fn drop_registration(
    sessions: &McpSessions,
    name: &str,
    client_id: &str,
) -> Result<(), StoreError> {
    let Some(mut record) = sessions.store.read::<McpSessionRecord>(name)? else {
        return Ok(());
    };
    if !record.client_registered || record.client_id != client_id || record.tokens.is_some() {
        return Ok(());
    }
    record.client_registered = false;
    record.client_id = String::new();
    record.client_method = ClientMethod::None;
    sessions.store.write_record(&record)
}

/// Sign `target` in: discover its authorization server, have a client,
/// show the person `present`'s consent, hand the authorization URL to
/// `open`, wait for the browser to come back, and keep the session once
/// every check holds.
///
/// # Errors
///
/// Returns [`McpSignInError`]; nothing is kept unless every step held.
#[allow(clippy::too_many_lines)]
pub async fn sign_in(
    sessions: &McpSessions,
    target: &McpTarget,
    request: &SignInRequest,
    present: &(dyn Fn(&Consent) + Send + Sync),
    open: &(dyn Fn(&Secret) + Send + Sync),
) -> Result<McpSignedIn, McpSignInError> {
    let transport = sessions.transport.as_ref();
    let reach = reach_for(&target.url)
        .await
        .map_err(McpSignInError::Configuration)?;
    let Discovered {
        resource,
        protected,
        server,
    } = discovery::discover(
        transport,
        &target.url,
        request.resource_metadata.as_deref(),
        target.issuer.as_deref(),
        reach,
    )
    .await?;
    let name = target.name();
    let previous: Option<McpSessionRecord> = sessions.store.read(&name)?;

    // The client: the person's, else a registration kept for this server
    // whose secret, if it needs one, is still kept, else a new one.
    let plan = match (&target.client_id, &previous) {
        (Some(id), _) => ClientPlan::Configured(id.clone()),
        (None, Some(record))
            if record.client_registered
                && record.issuer == server.issuer
                && record.resource == resource =>
        {
            let secret = match record.client_method {
                ClientMethod::None => Some(None),
                _ => sessions
                    .store
                    .read_tokens::<McpSessionRecord, McpSessionTokens>(record)
                    .ok()
                    .and_then(|t| t.client_secret)
                    .map(Some),
            };
            match secret {
                Some(secret) => ClientPlan::Reuse {
                    id: record.client_id.clone(),
                    method: registered_method(record.client_method),
                    secret,
                    port: record.redirect_port,
                },
                None => ClientPlan::Register,
            }
        }
        _ => ClientPlan::Register,
    };
    let (listener, plan) = match plan {
        ClientPlan::Configured(id) => {
            let listener = match target.redirect_port {
                Some(port) => tokio::net::TcpListener::bind(("127.0.0.1", port))
                    .await
                    .map_err(|_| McpSignInError::PortTaken(port))?,
                None => shared::listen(None)
                    .await
                    .map_err(McpSignInError::Listener)?,
            };
            (listener, ClientPlan::Configured(id))
        }
        ClientPlan::Reuse {
            id,
            method,
            secret,
            port,
        } => match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => (
                listener,
                ClientPlan::Reuse {
                    id,
                    method,
                    secret,
                    port,
                },
            ),
            // The registration names its port exactly; another is a new
            // registration.
            Err(_) => (
                shared::listen(target.redirect_port)
                    .await
                    .map_err(McpSignInError::Listener)?,
                ClientPlan::Register,
            ),
        },
        ClientPlan::Register => (
            shared::listen(target.redirect_port)
                .await
                .map_err(McpSignInError::Listener)?,
            ClientPlan::Register,
        ),
    };
    let port = listener
        .local_addr()
        .map_err(McpSignInError::Listener)?
        .port();
    let attempt = Attempt::loopback(port, CALLBACK_PATH)?;
    let reused = matches!(plan, ClientPlan::Reuse { .. });
    let (client_id, method, secret, registered) = match plan {
        ClientPlan::Configured(id) => (id, RegisteredMethod::None, None, false),
        ClientPlan::Reuse {
            id, method, secret, ..
        } => (id, method, secret, true),
        ClientPlan::Register => {
            let endpoint = server.registration_endpoint.as_deref().ok_or_else(|| {
                McpSignInError::Configuration(format!(
                    "the authorization server {} offers no registration; register a client \
                     there and name it as `client_id` in the binding",
                    server.issuer
                ))
            })?;
            let made =
                discovery::register(transport, endpoint, &attempt.redirect_uri, reach).await?;
            (made.client_id, made.method, made.secret, true)
        }
    };
    let client = discovery::client_of(&client_id, method, secret.as_ref());

    // The person's choice first, then the server's narrowest statement
    // (provisional).
    let scopes = if !target.scopes.is_empty() {
        target.scopes.clone()
    } else if !request.challenge_scopes.is_empty() {
        request.challenge_scopes.clone()
    } else if let Some(asked) = previous.as_ref().filter(|record| {
        !record.asked_scopes.is_empty()
            && record.resource == resource
            && record.issuer == server.issuer
    }) {
        // The scopes its server last asked for, which a waiting call needs,
        // whether the person signs in at the terminal or from a client; a
        // record kept for another URL or issuer is not used, so no server is
        // asked another's scopes.
        asked.asked_scopes.clone()
    } else {
        protected
            .as_ref()
            .map(|p| p.scopes_supported.clone())
            .unwrap_or_default()
    };
    // Who is signed in: `openid` asked beside the scopes it needs wherever
    // the server's metadata lists it and publishes the keys its ID token is
    // checked. A server listing it with no keys is asked nothing
    // more, and names no account, rather than failing a sign-in its ID token
    // could not be checked for.
    let mut scopes = scopes;
    if server.scopes_supported.iter().any(|s| s == oauth::OPENID)
        && server.jwks_uri.is_some()
        && !scopes.iter().any(|s| s == oauth::OPENID)
    {
        scopes.insert(0, oauth::OPENID.to_owned());
    }
    present(&Consent {
        integration: target.integration.clone(),
        url: resource.clone(),
        issuer: server.issuer.clone(),
        authorization_endpoint: server.authorization_endpoint.clone(),
        token_endpoint: server.token_endpoint.clone(),
        scopes: scopes.clone(),
    });
    let shared_server = server.server(reach);
    let asked = AuthorizationRequest {
        client_id: client_id.clone(),
        scopes: scopes.clone(),
        resource: Some(resource.clone()),
        parameters: Vec::new(),
    };
    open(&attempt.authorization_url(&shared_server, &asked));
    // A request to the callback's path without this attempt's state is
    // answered as not this sign-in's, and the wait goes on; one with it
    // ends the wait, a decline included. Its issuer is checked before its code
    // is used.
    let callback = tokio::time::timeout(
        SIGN_IN_WAIT,
        shared::wait_for_callback(
            &listener,
            |target| Callback::read(target, CALLBACK_PATH),
            |callback| attempt.is_for(callback),
        ),
    )
    .await
    .map_err(|_| McpSignInError::TimedOut)?
    .map_err(McpSignInError::Listener)?;
    drop(listener);
    let code = attempt.accept(&callback, &shared_server)?;
    let (tokens, _): (oauth::Tokens, Standard) = match attempt
        .exchange(transport, &shared_server, &client, &code, Some(&resource))
        .await
    {
        Ok(exchanged) => exchanged,
        Err(error) => {
            // A kept registration the server no longer knows is not offered
            // again: the next sign-in registers.
            if reused
                && matches!(&error, SignInError::Issuer { code: Some(code), .. }
                    if code == "invalid_client")
                && let Ok(lock) = shared::hold(&sessions.store, &name).await
            {
                let _ = drop_registration(sessions, &name, &client_id);
                drop(lock);
            }
            return Err(error.into());
        }
    };
    // An ID token is checked only where `openid` was asked, against this
    // attempt's nonce; who it names is the account.
    let mut account = None;
    if let (Some(id_token), Some(nonce)) = (&tokens.id_token, attempt.nonce_for(&asked)) {
        let identity = oauth::validate_id_token(
            transport,
            &shared_server,
            id_token,
            &client_id,
            Some(nonce),
            unix_seconds(sessions.clock.now()),
        )
        .await?;
        account = Some(account_of(&shared_server.issuer, &identity.subject));
    }
    let now = sessions.clock.now();
    let mut record = McpSessionRecord {
        schema_version: MCP_SESSION_VERSION,
        extension_id: name.clone(),
        integration: target.integration.clone(),
        resource,
        issuer: server.issuer.clone(),
        authorization_endpoint: server.authorization_endpoint.clone(),
        token_endpoint: server.token_endpoint.clone(),
        revocation_endpoint: server.revocation_endpoint.clone(),
        jwks_uri: server.jwks_uri.clone(),
        client_id,
        client_method: method_of(method),
        client_registered: registered,
        redirect_port: port,
        // The scopes granted; the ones asked when the server names none
        // (RFC 6749: it names them only when they differ).
        scopes: if tokens.scopes.is_empty() {
            scopes
        } else {
            tokens.scopes.clone()
        },
        access_expires_at: tokens.expires_in.map(|seconds| {
            unix_seconds(now).saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX))
        }),
        saved_at: now.to_rfc3339(),
        tokens: None,
        // What the server asked for is asked for now, so a sign-in
        // clears it.
        asked_scopes: Vec::new(),
        account,
    };
    let kept = McpSessionTokens {
        access: tokens.access,
        refresh: tokens.refresh,
        id_token: tokens.id_token,
        client_secret: secret,
    };
    // Under the session's lock, so no renewal in another process writes over
    // this sign-in; what it replaces read again once it is held.
    let lock = shared::hold(&sessions.store, &name).await?;
    let current: Option<McpSessionRecord> = sessions.store.read(&name)?;
    // Judged against the record as it stands under the lock, the last
    // sign-in's, signed out or not.
    let changed = account_changed(current.as_ref(), record.account.as_deref());
    let replaced = match &current {
        Some(old) if old.tokens.is_some() => sessions
            .store
            .read_tokens::<McpSessionRecord, McpSessionTokens>(old)
            .ok()
            .map(|t| (old.clone(), t)),
        _ => None,
    };
    {
        use oath_execution::account::SignInTokens as _;
        sessions
            .store
            .save_anywhere(&mut record, &kept.to_secret(), request.place)?;
    }
    drop(lock);
    // The session this sign-in replaced is ended where its server offers
    // revocation, so no live refresh token is left behind it.
    if let Some((old, old_tokens)) = replaced {
        revoke_refresh(sessions, &old, &old_tokens).await;
    }
    Ok(McpSignedIn {
        record,
        first: previous.is_none(),
        account_changed: changed,
        withdrawn: None,
    })
}

/// Undo a sign-in whose account change could not be committed: under the
/// session's lock, forget its tokens here, and the account it named, so nothing
/// is sent as that account under the answers the commit would have withdrawn,
/// and the next sign-in is judged a change of account again. The server is not
/// told: the person signs in again.
///
/// # Errors
///
/// Returns [`StoreError`] when the record cannot be read or written.
pub async fn forget_account(sessions: &McpSessions, target: &McpTarget) -> Result<(), StoreError> {
    let name = target.name();
    let lock = shared::hold(&sessions.store, &name).await?;
    let Some(mut record) = sessions.store.read::<McpSessionRecord>(&name)? else {
        return Ok(());
    };
    if record.tokens.is_some() {
        sessions.store.sign_out::<McpSessionRecord>(&name)?;
        record = sessions
            .store
            .read::<McpSessionRecord>(&name)?
            .ok_or_else(|| StoreError::Unknown(name.clone()))?;
    }
    record.account = None;
    sessions.store.write_record(&record)?;
    drop(lock);
    Ok(())
}

/// Revoke `tokens`' refresh token at `record`'s server, where it offers
/// revocation. The access token is never sent there: it goes to its
/// integration's URL alone. Whether the server was told.
async fn revoke_refresh(
    sessions: &McpSessions,
    record: &McpSessionRecord,
    tokens: &McpSessionTokens,
) -> bool {
    let Some(refresh) = &tokens.refresh else {
        return false;
    };
    if record.revocation_endpoint.is_none() {
        return false;
    }
    let Ok(reach) = reach_for(&record.resource).await else {
        return false;
    };
    let client = discovery::client_of(
        &record.client_id,
        registered_method(record.client_method),
        tokens.client_secret.as_ref(),
    );
    oauth::revoke(
        sessions.transport.as_ref(),
        &server_of(record, reach),
        &client,
        refresh,
        "refresh_token",
    )
    .await
    .is_ok()
}

/// What signing out did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSignedOut {
    /// The server revoked the session, and it was forgotten here.
    Revoked,
    /// It was forgotten here, and the server offers no revocation or could
    /// not be told: the person revokes the app at the server.
    ForgottenOnly,
    /// It had no session to end.
    AlreadySignedOut,
}

/// Sign `target` out: under its lock, revoke its refresh token where its
/// server offers revocation, then forget its tokens here, keeping a public
/// client's registration.
///
/// # Errors
///
/// Returns [`StoreError::Unknown`] for an integration never signed in, and
/// [`StoreError`] when its tokens cannot be removed.
pub async fn sign_out(
    sessions: &McpSessions,
    target: &McpTarget,
) -> Result<McpSignedOut, StoreError> {
    let out = shared::sign_out(
        &sessions.store,
        &target.name(),
        |record: McpSessionRecord, tokens: McpSessionTokens| async move {
            revoke_refresh(sessions, &record, &tokens).await
        },
    )
    .await?;
    Ok(match out {
        shared::SignedOut::Revoked => McpSignedOut::Revoked,
        shared::SignedOut::ForgottenOnly => McpSignedOut::ForgottenOnly,
        shared::SignedOut::AlreadySignedOut => McpSignedOut::AlreadySignedOut,
    })
}

/// An integration's sign-in, as a person is shown it: never a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionState {
    /// Whether a session is kept and its tokens with it.
    pub signed_in: bool,
    /// Whether what is kept is for the integration's URL, issuer and client
    /// as configured now; one that is not is not used.
    pub current: bool,
    /// The authorization server it was signed in at.
    pub issuer: Option<String>,
    /// The scopes granted.
    pub scopes: Vec<String>,
    /// When its access expires, in Unix seconds.
    pub access_expires_at: Option<i64>,
    /// Where its tokens are.
    pub place: Option<TokenPlace>,
}

/// `target`'s sign-in, as a person is shown it.
///
/// # Errors
///
/// As [`SignInStore::read`].
pub fn state(sessions: &McpSessions, target: &McpTarget) -> Result<SessionState, StoreError> {
    let Some(record) = sessions.store.read::<McpSessionRecord>(&target.name())? else {
        return Ok(SessionState {
            signed_in: false,
            current: false,
            issuer: None,
            scopes: Vec::new(),
            access_expires_at: None,
            place: None,
        });
    };
    let current = target.resource().is_ok_and(|resource| {
        record.matches(
            &resource,
            target.issuer.as_deref(),
            target.client_id.as_deref(),
        )
    });
    Ok(SessionState {
        signed_in: record.tokens.is_some(),
        current,
        issuer: Some(record.issuer),
        scopes: record.scopes,
        access_expires_at: record.access_expires_at,
        place: record.tokens,
    })
}

/// What a sign-in started now would ask, as a waiting call's pending
/// sign-in shows it before any discovery: never a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// The authorization server: the binding's, else the one the session
    /// kept for this URL was signed in at; `None` until discovery names it.
    pub issuer: Option<String>,
    /// The scopes it would ask for: the binding's, else those the server
    /// last asked for; none asks for the server's own choice.
    pub scopes: Vec<String>,
}

/// What a sign-in of `target` started now would ask (order for the scopes,
/// before the metadata is read). A record that cannot be read is taken as none,
/// and so is one kept for another URL, or for another issuer than the binding
/// names, as [`sign_in`] takes it.
#[must_use]
pub fn wanted(sessions: &McpSessions, target: &McpTarget) -> Wanted {
    let record = sessions
        .store
        .read::<McpSessionRecord>(&target.name())
        .ok()
        .flatten()
        .filter(|record| {
            target
                .resource()
                .is_ok_and(|resource| record.matches(&resource, target.issuer.as_deref(), None))
        });
    Wanted {
        issuer: target
            .issuer
            .clone()
            .or_else(|| record.as_ref().map(|r| r.issuer.clone())),
        scopes: if target.scopes.is_empty() {
            record.map(|r| r.asked_scopes).unwrap_or_default()
        } else {
            target.scopes.clone()
        },
    }
}

/// Why a session's access could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessError {
    /// Its person must sign in, or sign in again.
    NeedsSignIn {
        /// Why.
        reason: SignInReason,
        /// What they are told, naming no material.
        detail: String,
    },
    /// It could not be renewed now; the session is kept.
    Unavailable(String),
}

/// One integration's session, as its calls use it: the access token read
/// at each request and renewed as it is used.
#[derive(Clone)]
pub struct McpSession {
    sessions: McpSessions,
    target: McpTarget,
}

impl std::fmt::Debug for McpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpSession")
            .field("integration", &self.target.integration)
            .finish_non_exhaustive()
    }
}

impl McpSession {
    /// `target`'s session in `sessions`.
    #[must_use]
    pub const fn new(sessions: McpSessions, target: McpTarget) -> Self {
        Self { sessions, target }
    }

    /// The integration it is for.
    #[must_use]
    pub const fn target(&self) -> &McpTarget {
        &self.target
    }

    fn now(&self) -> i64 {
        unix_seconds(self.sessions.clock.now())
    }

    /// Whether access expiring at `expires_at` is due for renewal: within
    /// [`RENEW_BEFORE_SECONDS`] of it. An expiry the server never gave is
    /// renewed only when the server refuses the token, never at each use.
    fn due(&self, expires_at: Option<i64>) -> bool {
        expires_at.is_some_and(|at| at - self.now() <= RENEW_BEFORE_SECONDS)
    }

    fn needs(&self, reason: SignInReason, why: &str) -> AccessError {
        AccessError::NeedsSignIn {
            reason,
            detail: format!("{why}; {}", self.target.sign_in_again()),
        }
    }

    fn store_error(&self, error: StoreError) -> AccessError {
        match error {
            StoreError::Unknown(_) | StoreError::SignedOut(_) => {
                self.needs(SignInReason::NotSignedIn, "it is not signed in")
            }
            StoreError::Busy(_) => AccessError::Unavailable(error.to_string()),
            // A file that is not the person's alone, or cannot be read, is
            // not retried into: the person is told.
            other => self.needs(SignInReason::NotSignedIn, &other.to_string()),
        }
    }

    /// Its record, checked to be for the integration as configured now.
    async fn read(&self) -> Result<(McpSessionRecord, McpSessionTokens), AccessError> {
        let (record, tokens) = shared::read::<McpSessionRecord, McpSessionTokens>(
            &self.sessions.store,
            &self.target.name(),
        )
        .await
        .map_err(|e| self.store_error(e))?;
        self.check(&record)?;
        Ok((record, tokens))
    }

    /// A record whose URL, issuer or configured client no longer matches
    /// the integration's configuration is not used.
    fn check(&self, record: &McpSessionRecord) -> Result<(), AccessError> {
        let resource = self
            .target
            .resource()
            .map_err(|why| self.needs(SignInReason::Stale, &why))?;
        if !record.matches(
            &resource,
            self.target.issuer.as_deref(),
            self.target.client_id.as_deref(),
        ) {
            return Err(self.needs(
                SignInReason::Stale,
                "the session kept was signed in for another URL, issuer or client than the \
                 integration's configuration names now, so it is not used",
            ));
        }
        Ok(())
    }

    /// The access token for one request, renewed first when it is due.
    ///
    /// # Errors
    ///
    /// Returns [`AccessError`] when there is none to send.
    pub async fn access(&self) -> Result<Secret, AccessError> {
        Ok(self.access_granted().await?.0)
    }

    /// The access token for one request, as [`McpSession::access`] has it,
    /// and the scopes the session was granted.
    ///
    /// # Errors
    ///
    /// As [`McpSession::access`].
    pub async fn access_granted(&self) -> Result<(Secret, Vec<String>), AccessError> {
        let (record, tokens) = self.read().await?;
        if self.due(record.access_expires_at) {
            return self.renew_to_its_end().await;
        }
        Ok((tokens.access, record.scopes))
    }

    /// Keep `scopes` as what its server asked a sign-in for, under the
    /// session's lock, its record read again once the lock is held: what the
    /// next sign-in asks for when the binding names none, and what a waiting
    /// call's pending sign-in shows. Nothing is kept for an integration with no
    /// record, nor for no scopes.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the record cannot be read or written.
    pub async fn ask_for(&self, scopes: &[String]) -> Result<(), StoreError> {
        if scopes.is_empty() {
            return Ok(());
        }
        let name = self.target.name();
        let lock = shared::hold(&self.sessions.store, &name).await?;
        let Some(mut record) = self.sessions.store.read::<McpSessionRecord>(&name)? else {
            return Ok(());
        };
        if record.asked_scopes == scopes {
            return Ok(());
        }
        record.asked_scopes = scopes.to_vec();
        let store = self.sessions.store.clone();
        let written = tokio::task::spawn_blocking(move || store.write_record(&record))
            .await
            .map_err(|e| StoreError::Busy(format!("{name}: {e}")))?;
        drop(lock);
        written
    }

    /// The server refused `refused`: mark it expired under the lock, unless
    /// another call or process already replaced it, and renew.
    ///
    /// # Errors
    ///
    /// Returns [`AccessError`] when no renewed token can be had.
    pub async fn refused(&self, refused: &Secret) -> Result<(Secret, Vec<String>), AccessError> {
        shared::mark_refused::<McpSessionRecord, McpSessionTokens>(
            &self.sessions.store,
            &self.target.name(),
            Secret::new(refused.expose_to_send().to_owned()),
            self.now(),
        )
        .await
        .map_err(|e| self.store_error(e))?;
        let (record, tokens) = self.read().await?;
        if tokens.access.expose_to_send() != refused.expose_to_send()
            && !self.due(record.access_expires_at)
        {
            // Another call or process renewed it meanwhile.
            return Ok((tokens.access, record.scopes));
        }
        self.renew_to_its_end().await
    }

    /// [`Self::renew`], to its end though the call that waits on it is
    /// dropped, as a cancelled turn's is: the server rotates the refresh token
    /// before it answers, so a renewal dropped then would leave only the spent
    /// one, and end the session.
    async fn renew_to_its_end(&self) -> Result<(Secret, Vec<String>), AccessError> {
        let session = self.clone();
        shared::to_its_end(async move { session.renew().await })
            .await
            .map_err(|e| {
                AccessError::Unavailable(format!(
                    "the session of integration {} could not be renewed now: {e}",
                    self.target.integration
                ))
            })?
    }

    /// Renew under the session's lock, reading it again once the lock is
    /// held, so a second process finds the first's renewal rather than
    /// spending a rotated refresh token.
    async fn renew(&self) -> Result<(Secret, Vec<String>), AccessError> {
        let name = self.target.name();
        let (lock, mut record, tokens) = match shared::read_again_under_lock::<
            McpSessionRecord,
            McpSessionTokens,
        >(&self.sessions.store, &name, |record| {
            self.due(record.access_expires_at)
        })
        .await
        .map_err(|e| self.store_error(e))?
        {
            ReadAgain::Current(tokens) => {
                let (record, _) = self.read().await?;
                return Ok((tokens.access, record.scopes));
            }
            ReadAgain::Due {
                record,
                tokens,
                lock,
            } => (lock, record, tokens),
        };
        self.check(&record)?;
        let unexpired = record.access_expires_at.is_some_and(|at| at > self.now());
        let Some(refresh) = &tokens.refresh else {
            // A session given no refresh token ends with its access token.
            return Err(self.needs(
                SignInReason::RenewalFailed,
                "its access ended and the server gave no refresh token to renew it",
            ));
        };
        let reach = reach_for(&record.resource)
            .await
            .map_err(AccessError::Unavailable)?;
        let client = discovery::client_of(
            &record.client_id,
            registered_method(record.client_method),
            tokens.client_secret.as_ref(),
        );
        let renewed = match oauth::refresh::<Standard>(
            self.sessions.transport.as_ref(),
            &server_of(&record, reach),
            &client,
            refresh,
            Some(&record.resource),
            &[],
        )
        .await
        {
            Ok((renewed, _)) => renewed,
            Err(RefreshError::Unavailable(why)) => {
                // The session is kept; a token not yet expired still serves.
                if unexpired {
                    return Ok((tokens.access, record.scopes));
                }
                return Err(AccessError::Unavailable(format!(
                    "the session of integration {} could not be renewed now: {why}",
                    self.target.integration
                )));
            }
            Err(ended) => {
                // Spent or refused: its tokens forgotten here, so nothing
                // tries them again. A client the server no longer knows
                // goes with them where the host registered it, so the next
                // sign-in registers again rather than offering it; the lock is
                // still held.
                let _ = self.sessions.store.sign_out::<McpSessionRecord>(&name);
                if matches!(ended, RefreshError::InvalidClient) {
                    let _ = drop_registration(&self.sessions, &name, &record.client_id);
                }
                return Err(self.needs(
                    SignInReason::RenewalFailed,
                    &format!("its session could not be renewed ({ended})"),
                ));
            }
        };
        // The issuer has rotated the refresh token; until the session is
        // written, the one kept here is spent, and the next renewal is
        // refused as a reused token and asks its person to sign in again
        // (row).
        oath_core::failpoint!("mcp_session.renewed");
        let now = self.sessions.clock.now();
        record.access_expires_at = renewed.expires_in.map(|seconds| {
            unix_seconds(now).saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX))
        });
        if !renewed.scopes.is_empty() {
            record.scopes.clone_from(&renewed.scopes);
        }
        record.saved_at = now.to_rfc3339();
        let access = Secret::new(renewed.access.expose_to_send().to_owned());
        let scopes = record.scopes.clone();
        let next = McpSessionTokens {
            access: renewed.access,
            // A rotated refresh token replaces the old; one not rotated is
            // kept, the old still the one the server holds.
            refresh: renewed.refresh.or(tokens.refresh),
            id_token: tokens.id_token,
            client_secret: tokens.client_secret,
        };
        let store = self.sessions.store.clone();
        tokio::task::spawn_blocking(move || {
            use oath_execution::account::SignInTokens as _;
            store.save(&record, &next.to_secret())
        })
        .await
        .map_err(|e| AccessError::Unavailable(e.to_string()))?
        .map_err(|e| self.store_error(e))?;
        drop(lock);
        Ok((access, scopes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The person is shown the integration, its URL, the issuer and the scopes,
    // and told the host acts as them there, before a browser opens.
    #[test]
    fn the_consent_shown_names_the_server_the_issuer_and_the_scopes() {
        let lines = Consent {
            integration: "tracker".into(),
            url: "https://mcp.example.com/mcp".into(),
            issuer: "https://auth.example.com".into(),
            authorization_endpoint: "https://auth.example.com/authorize".into(),
            token_endpoint: "https://auth.example.com/token".into(),
            scopes: vec!["issues:read".into()],
        }
        .lines()
        .join("\n");
        for part in [
            "tracker",
            "https://mcp.example.com/mcp",
            "https://auth.example.com",
            "issues:read",
            "acts as you",
            "Your browser opens auth.example.com.",
            "The code is exchanged at auth.example.com.",
        ] {
            assert!(lines.contains(part), "{lines}");
        }
        assert!(!lines.contains("not the issuer's"), "{lines}");
    }

    // The host the browser opens and the host the code is exchanged at are each
    // named, and said plainly when not on the issuer's own origin, another port
    // or scheme included.
    #[test]
    fn the_consent_names_the_browsers_and_the_exchanges_hosts_off_the_issuers_origin() {
        let lines = Consent {
            integration: "tracker".into(),
            url: "https://mcp.example.com/mcp".into(),
            issuer: "https://auth.example.com".into(),
            authorization_endpoint: "https://login.example.com/authorize".into(),
            token_endpoint: "https://auth.example.com:8443/token".into(),
            scopes: Vec::new(),
        }
        .lines()
        .join("\n");
        assert!(
            lines.contains(
                "Your browser opens login.example.com, which is not the issuer's address. The \
                 code is exchanged at auth.example.com:8443, which is not the issuer's address."
            ),
            "{lines}"
        );
    }

    fn record(account: Option<&str>) -> McpSessionRecord {
        McpSessionRecord {
            schema_version: MCP_SESSION_VERSION,
            extension_id: "extension_x".into(),
            integration: "tracker".into(),
            resource: "https://mcp.example.com/mcp".into(),
            issuer: "https://auth.example.com".into(),
            authorization_endpoint: "https://auth.example.com/authorize".into(),
            token_endpoint: "https://auth.example.com/token".into(),
            revocation_endpoint: None,
            jwks_uri: None,
            client_id: "c".into(),
            client_method: ClientMethod::None,
            client_registered: true,
            redirect_port: 1,
            scopes: Vec::new(),
            access_expires_at: None,
            saved_at: String::new(),
            tokens: None,
            asked_scopes: Vec::new(),
            account: account.map(str::to_owned),
        }
    }

    // The account is a digest of the issuer and the subject, each telling one
    // account from another, never holding the subject; a first sign-in changes
    // nothing; another account, or either side unknown, is a change, failing
    // closed.
    #[test]
    fn an_account_is_a_digest_and_a_change_is_judged_failing_closed() {
        let one = account_of("https://auth.example.com", "person-1");
        assert!(one.starts_with("blake3:"), "{one}");
        assert!(!one.contains("person-1"));
        assert_eq!(one, account_of("https://auth.example.com", "person-1"));
        assert_ne!(one, account_of("https://auth.example.com", "person-2"));
        assert_ne!(one, account_of("https://other.example.com", "person-1"));
        // The parts are told apart: no issuer and subject run together.
        assert_ne!(account_of("ab", "c"), account_of("a", "bc"));

        let two = account_of("https://auth.example.com", "person-2");
        assert!(!account_changed(None, Some(&one)));
        assert!(!account_changed(None, None));
        assert!(!account_changed(Some(&record(Some(&one))), Some(&one)));
        assert!(account_changed(Some(&record(Some(&one))), Some(&two)));
        assert!(account_changed(Some(&record(Some(&one))), None));
        assert!(account_changed(Some(&record(None)), Some(&one)));
        assert!(account_changed(Some(&record(None)), None));
    }
}
