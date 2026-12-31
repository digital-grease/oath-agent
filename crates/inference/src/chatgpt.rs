//! Sign in with ChatGPT, for an open-source app: the protocol a person's
//! ChatGPT plan is reached through (and OpenAI's own documentation, copied).
//!
//! This is OpenAI's profile of the shared client, [`crate::oauth`], which holds
//! the protocol any authorization server speaks. What is OpenAI's alone stays
//! here: registration inside the authorization request
//! (`client_id=dynamic_agent_client` with `agent_name_hint`, the issued client
//! returned in the callback), `ext_agent_host_id` and the host's identity, the
//! fixed endpoints in place of discovery, the fixed scopes, resource and plan
//! scope, `prompt=consent` to turn plan use on, `earliest_refresh_at`, the refresh
//! error names beyond `invalid_grant`, an ID token required at every sign-in, port
//! 1455 and `/auth/callback`, and the models an account may use.
//!
//! The host keeps an account, and renews it under a lock, elsewhere
//! (`oath_execution` and `oath_runtime`).
//!
//! Every token is a [`Secret`]: it never prints, and nothing here logs a
//! request. An error names a code or a status, never material.

use oath_core::secret::Secret;
use serde::Deserialize;

use crate::http::{HttpTransport, Reach};
use crate::oauth::{self, AuthorizationRequest, AuthorizationServer, Client};

pub use crate::oauth::{
    CLOCK_LEEWAY_SECONDS, ISSUER_TIMEOUT, Identity, RefreshError, SignInError, bearer,
    percent_decode, percent_encode, random_text,
};

// What this module's tests, written against single module, read from it by `use
// super::*`.
#[cfg(test)]
use crate::http::TransportError;
#[cfg(test)]
use crate::oauth::{base64url, from_base64url};
#[cfg(test)]
use base64::Engine as _;
#[cfg(test)]
use http::{HeaderName, HeaderValue};
#[cfg(test)]
use std::time::Duration;

/// The name the host registers itself: the app's own, the same on every
/// installation.
pub const AGENT_NAME: &str = "oath-agent";

/// The client identifier a first sign-in registers with; never the one an
/// account keeps.
pub const REGISTER_CLIENT: &str = "dynamic_agent_client";

/// The scope that lets a token use the person's ChatGPT plan.
pub const PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";

/// Every scope asked for: identity, renewal, and the plan.
pub const SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";

/// The resource the tokens are for.
pub const RESOURCE: &str = "https://api.openai.com/v1";

/// The one endpoint a plan's access token is sent to for inference.
pub const RESPONSES_ENDPOINT: &str = "https://api.openai.com/v1/responses";

/// The path of the loopback callback; only the port may vary.
pub const CALLBACK_PATH: &str = "/auth/callback";

/// The port a first sign-in listens on when it is free.
pub const PREFERRED_PORT: u16 = 1455;

/// Where a person manages their plan's usage.
pub const USAGE_PAGE: &str = "https://chatgpt.com/settings/usage";

/// The issuer's endpoints. [`Issuer::openai`] in production; a test points
/// them at a loopback server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer {
    /// The `iss` an ID token must carry.
    pub issuer: String,
    /// Where a browser is sent to sign in.
    pub authorization: String,
    /// Where a code is exchanged and access renewed.
    pub token: String,
    /// Where a session is ended.
    pub revocation: String,
    /// The issuer's signing keys.
    pub jwks: String,
    /// The API's base, for the list of models.
    pub api: String,
}

impl Issuer {
    /// OpenAI's, as its discovery document gives them
    /// (`https://auth.openai.com/.well-known/openid-configuration`).
    #[must_use]
    pub fn openai() -> Self {
        Self {
            issuer: "https://auth.openai.com".to_owned(),
            authorization: "https://auth.openai.com/api/accounts/authorize".to_owned(),
            token: "https://auth.openai.com/api/accounts/oauth/token".to_owned(),
            revocation: "https://auth.openai.com/api/accounts/oauth/revoke".to_owned(),
            jwks: "https://auth.openai.com/.well-known/jwks.json".to_owned(),
            api: RESOURCE.to_owned(),
        }
    }

    /// Its endpoints as the shared client reads them: OpenAI offers
    /// revocation and publishes its keys.
    #[must_use]
    pub fn server(&self) -> AuthorizationServer {
        AuthorizationServer {
            issuer: self.issuer.clone(),
            authorization_endpoint: self.authorization.clone(),
            token_endpoint: self.token.clone(),
            revocation_endpoint: Some(self.revocation.clone()),
            jwks_uri: Some(self.jwks.clone()),
            reach: crate::http::Reach::Anywhere,
            // OpenAI's discovery document does not say it names itself in
            // its callbacks; a callback that names an issuer anyway is held
            // to it.
            iss_in_callback: false,
        }
    }
}

/// The codes a renewal fails with that end a session (OpenAI's "Refresh
/// errors"): RFC 6749's `invalid_grant`, which the shared client always
/// ends a session on, and OpenAI's own.
const UNUSABLE: [&str; 6] = [
    "invalid_grant",
    "invalid_refresh_token",
    "token_expired",
    "refresh_token_expired",
    "refresh_token_invalidated",
    "refresh_token_reused",
];

/// A version 4 UUID from the operating system's random source, as the
/// `urn:uuid:` a host identity is.
///
/// # Errors
///
/// Returns [`SignInError::Random`] if the source fails.
pub fn new_host_id() -> Result<String, SignInError> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| SignInError::Random)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// Whether `id` is a host identity the host makes: `urn:uuid:` and a
/// lowercase hyphenated UUID.
#[must_use]
pub fn valid_host_id(id: &str) -> bool {
    let Some(uuid) = id.strip_prefix("urn:uuid:") else {
        return false;
    };
    uuid.len() == 36
        && uuid.char_indices().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        })
}

/// Which client an attempt signs in with.
#[derive(Debug)]
pub enum ClientChoice {
    /// A new account: register a client for it.
    Register,
    /// An account signed in before, with the client it was issued. The URL
    /// shown names no account, since a browser is handed it as a process
    /// argument other users can read: the hint of one goes to the person's own
    /// browser by another way ([`Attempt::hinted_url`]).
    Returning {
        /// The issued client.
        client_id: String,
        /// Ask the person to consent again, as OpenAI's errors page says
        /// turning plan use on after a decline does (`prompt=consent`).
        /// Never on an ordinary sign-in.
        consent: bool,
    },
}

/// One authorization attempt: the shared client's [`oauth::Attempt`], its
/// values read through it, and the client OpenAI's registration chooses.
#[derive(Debug)]
pub struct Attempt {
    /// Which client it signs in with.
    pub client: ClientChoice,
    attempt: oauth::Attempt,
}

impl std::ops::Deref for Attempt {
    type Target = oauth::Attempt;

    /// The shared attempt: its redirect, `state` and `nonce`.
    fn deref(&self) -> &oauth::Attempt {
        &self.attempt
    }
}

impl Attempt {
    /// A new attempt for `client`, returning to `127.0.0.1` on `port`.
    ///
    /// # Errors
    ///
    /// Returns [`SignInError::Random`] if no random value could be made.
    pub fn new(client: ClientChoice, port: u16) -> Result<Self, SignInError> {
        Ok(Self {
            client,
            attempt: oauth::Attempt::loopback(port, CALLBACK_PATH)?,
        })
    }

    /// The client this attempt's exchange uses, once its callback is known:
    /// a returning account's, or the one a registration issued.
    #[must_use]
    pub fn returning_client(&self) -> Option<&str> {
        match &self.client {
            ClientChoice::Returning { client_id, .. } => Some(client_id),
            ClientChoice::Register => None,
        }
    }

    /// What this attempt asks OpenAI for, for host `host_id`: a
    /// registration or the returning client, every scope, and the API as
    /// the resource.
    fn request(&self, host_id: &str, hint: Option<&Secret>) -> AuthorizationRequest {
        let mut parameters = Vec::new();
        let client_id = match &self.client {
            ClientChoice::Register => {
                parameters.push(("agent_name_hint".to_owned(), AGENT_NAME.to_owned()));
                REGISTER_CLIENT.to_owned()
            }
            ClientChoice::Returning { client_id, consent } => {
                if *consent {
                    parameters.push(("prompt".to_owned(), "consent".to_owned()));
                }
                client_id.clone()
            }
        };
        if let Some(hint) = hint {
            parameters.push(("id_token_hint".to_owned(), hint.expose_to_send().to_owned()));
        }
        parameters.push(("ext_agent_host_id".to_owned(), host_id.to_owned()));
        AuthorizationRequest {
            client_id,
            scopes: SCOPES.split(' ').map(str::to_owned).collect(),
            resource: Some(RESOURCE.to_owned()),
            parameters,
        }
    }

    /// The URL a browser opens, for host `host_id`. It carries the attempt's
    /// state and challenge, so it is shown to the person and never logged.
    #[must_use]
    pub fn authorization_url(&self, issuer: &Issuer, host_id: &str) -> Secret {
        self.attempt
            .authorization_url(&issuer.server(), &self.request(host_id, None))
    }

    /// [`Attempt::authorization_url`], with `id_token`, who signed in before, so the person
    /// is not asked which of their accounts they mean. It says who they are, so it is sent
    /// to their own browser and shown nowhere.
    #[must_use]
    pub fn hinted_url(&self, issuer: &Issuer, host_id: &str, id_token: &Secret) -> Secret {
        self.attempt
            .authorization_url(&issuer.server(), &self.request(host_id, Some(id_token)))
    }

    /// The callback checked against this attempt at `issuer`: the client to
    /// exchange with and the code.
    ///
    /// # Errors
    ///
    /// Returns [`SignInError::StateMismatch`] for another attempt's callback,
    /// [`SignInError::IssuerMismatch`] for one naming another issuer,
    /// [`SignInError::Denied`] for a declined one, and
    /// [`SignInError::NoClientIssued`] or [`SignInError::ClientMismatch`]
    /// when the client is not this attempt's.
    pub fn accept(
        &self,
        callback: &Callback,
        issuer: &Issuer,
    ) -> Result<(String, Secret), SignInError> {
        // The state first: nothing else of another attempt's callback is
        // read; then the issuer it names.
        self.attempt.check(callback, &issuer.server())?;
        let client = match (&self.client, &callback.client_id) {
            (ClientChoice::Register, Some(issued)) if issued != REGISTER_CLIENT => issued.clone(),
            (ClientChoice::Register, _) => return Err(SignInError::NoClientIssued),
            (ClientChoice::Returning { client_id, .. }, None) => client_id.clone(),
            (ClientChoice::Returning { client_id, .. }, Some(named)) if named == client_id => {
                client_id.clone()
            }
            (ClientChoice::Returning { .. }, Some(_)) => return Err(SignInError::ClientMismatch),
        };
        Ok((client, callback.code()?))
    }

    /// Exchange `code` for tokens, as `client`.
    ///
    /// # Errors
    ///
    /// Returns [`SignInError`] when the issuer refuses or cannot be reached.
    pub async fn exchange(
        &self,
        transport: &dyn HttpTransport,
        issuer: &Issuer,
        client: &str,
        code: &Secret,
    ) -> Result<Tokens, SignInError> {
        let (tokens, more) = self
            .attempt
            .exchange::<PlanMembers>(
                transport,
                &issuer.server(),
                &Client::public(client),
                code,
                Some(RESOURCE),
            )
            .await?;
        Tokens::from_parts(tokens, more)
    }
}

/// What came back to the loopback callback: the shared client's
/// [`oauth::Callback`], and the client OpenAI's registration issued.
#[derive(Debug, Default)]
pub struct Callback {
    /// What every callback carries.
    pub callback: oauth::Callback,
    /// The client a new registration was issued.
    pub client_id: Option<String>,
}

impl std::ops::Deref for Callback {
    type Target = oauth::Callback;

    /// The shared callback: its code, state, error and scope.
    fn deref(&self) -> &oauth::Callback {
        &self.callback
    }
}

impl Callback {
    /// The callback in `target`, a request's path and query: `None` unless
    /// the path is [`CALLBACK_PATH`] and every parameter decodes.
    #[must_use]
    pub fn read(target: &str) -> Option<Self> {
        let mut client_id = None;
        let callback = oauth::Callback::read_with(target, CALLBACK_PATH, |key, value| {
            if key == "client_id" {
                client_id = Some(value);
            }
        })?;
        Some(Self {
            callback,
            client_id,
        })
    }
}

/// What OpenAI's token endpoint answers: the shared client's
/// [`oauth::Tokens`], an expiry it always gives, and the earliest it will
/// renew them.
#[derive(Debug)]
pub struct Tokens {
    /// The access token, an hour's.
    pub access: Secret,
    /// The rotating refresh token, when `offline_access` was granted.
    pub refresh: Option<Secret>,
    /// The ID token, when one was issued.
    pub id_token: Option<Secret>,
    /// How long the access token lives, in seconds.
    pub expires_in: u64,
    /// The granted scopes.
    pub scopes: Vec<String>,
    /// The earliest time, in Unix seconds, the issuer will renew them.
    pub earliest_refresh_at: Option<i64>,
}

/// OpenAI's own member of a token response.
#[derive(Deserialize)]
struct PlanMembers {
    #[serde(default)]
    earliest_refresh_at: Option<serde_json::Value>,
}

impl Tokens {
    fn from_parts(tokens: oauth::Tokens, more: PlanMembers) -> Result<Self, SignInError> {
        // OpenAI always says how long access lives; an answer that does not
        // is not its token response.
        let expires_in = tokens
            .expires_in
            .ok_or_else(|| SignInError::Malformed("not a token response".to_owned()))?;
        Ok(Self {
            access: tokens.access,
            refresh: tokens.refresh,
            id_token: tokens.id_token,
            expires_in,
            scopes: tokens.scopes,
            // Its form is not documented: a number of Unix seconds is read,
            // anything else is as if absent.
            earliest_refresh_at: more.earliest_refresh_at.and_then(|v| v.as_i64()),
        })
    }

    /// Whether the person consented to their plan being used.
    #[must_use]
    pub fn uses_plan(&self) -> bool {
        self.scopes.iter().any(|s| s == PLAN_SCOPE)
    }
}

/// Renew access with `refresh`, as `client`.
///
/// # Errors
///
/// Returns [`RefreshError`], sorted by whether the session survives.
pub async fn refresh(
    transport: &dyn HttpTransport,
    issuer: &Issuer,
    client: &str,
    refresh: &Secret,
) -> Result<Tokens, RefreshError> {
    let (tokens, more) = oauth::refresh::<PlanMembers>(
        transport,
        &issuer.server(),
        &Client::public(client),
        refresh,
        Some(RESOURCE),
        &UNUSABLE,
    )
    .await?;
    Tokens::from_parts(tokens, more).map_err(|e| RefreshError::Unavailable(e.to_string()))
}

/// End the session of `refresh` at the issuer. An empty `200` is success,
/// a token already invalid included.
///
/// # Errors
///
/// Returns [`SignInError`] when the issuer refuses or cannot be reached.
pub async fn revoke(
    transport: &dyn HttpTransport,
    issuer: &Issuer,
    client: &str,
    refresh: &Secret,
) -> Result<(), SignInError> {
    oauth::revoke(
        transport,
        &issuer.server(),
        &Client::public(client),
        refresh,
        "refresh_token",
    )
    .await
}

/// Check `id_token` against the issuer's published keys, its issuer, its
/// audience `client`, its expiry at `now_unix`, and, at a sign-in, the
/// attempt's `nonce`.
///
/// # Errors
///
/// Returns [`SignInError::IdToken`] for a token that does not hold, and
/// [`SignInError`] when the keys cannot be fetched.
pub async fn validate_id_token(
    transport: &dyn HttpTransport,
    issuer: &Issuer,
    id_token: &Secret,
    client: &str,
    nonce: Option<&str>,
    now_unix: i64,
) -> Result<Identity, SignInError> {
    oauth::validate_id_token(
        transport,
        &issuer.server(),
        id_token,
        client,
        nonce,
        now_unix,
    )
    .await
}

/// A model an account may use, as its plan lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanModel {
    /// The name a request sends.
    pub slug: String,
    /// The name a person reads.
    pub display_name: String,
}

/// The models the account of `access` may use, in the order the API gives
/// them, those listed for display alone.
///
/// # Errors
///
/// Returns [`SignInError`] when the API refuses or cannot be reached.
pub async fn catalog(
    transport: &dyn HttpTransport,
    issuer: &Issuer,
    access: &Secret,
) -> Result<Vec<PlanModel>, SignInError> {
    #[derive(Deserialize)]
    struct Entry {
        slug: String,
        #[serde(default)]
        display_name: Option<String>,
        #[serde(default)]
        visibility: Option<String>,
    }
    #[derive(Deserialize)]
    struct List {
        models: Vec<Entry>,
    }
    let response = transport
        .get(
            &format!("{}/models", issuer.api),
            vec![bearer(access)?],
            ISSUER_TIMEOUT,
            Reach::Anywhere,
        )
        .await?;
    if response.status != 200 {
        return Err(oauth::issuer_error(response.status, &response.body));
    }
    let list: List = serde_json::from_slice(&response.body)
        .map_err(|_| SignInError::Malformed("not a list of models".to_owned()))?;
    Ok(list
        .models
        .into_iter()
        .filter(|m| m.visibility.as_deref() == Some("list"))
        .map(|m| PlanModel {
            display_name: m.display_name.unwrap_or_else(|| m.slug.clone()),
            slug: m.slug,
        })
        .collect())
}

#[cfg(any(test, feature = "test-issuer"))]
pub mod testing;

#[cfg(test)]
mod tests;
