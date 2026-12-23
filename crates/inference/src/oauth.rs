//! The provider-neutral OAuth client: what was built for Sign in with ChatGPT, drawn
//! out so that a remote MCP server's sign-in uses the same code. [`crate::chatgpt`]
//! is OpenAI's profile of it.
//!
//! What is here is the protocol and nothing about where its results are
//! kept, nor about any one authorization server:
//!
//! - random values from the operating system, PKCE's `S256` verifier and
//!   challenge, `state` and `nonce` ([`random_text`], [`Attempt`]);
//! - an authorization request made general over its server's endpoints, its
//!   client, its scopes, its `resource` (RFC 8707) and its callback path
//!   ([`AuthorizationServer`], [`AuthorizationRequest`],
//!   [`Attempt::authorization_url`]), `nonce` sent only when `openid` is
//!   among the scopes;
//! - the callback read and checked, its `state` first, then the issuer it
//!   names (RFC 9207), before any code is exchanged ([`Callback`],
//!   [`Attempt::accept`]);
//! - a client authenticated at the token endpoint as it was registered, a
//!   public client by its identifier alone ([`Client`]);
//! - the code exchanged, access renewed with rotation and its failures
//!   sorted by whether the session survives, as RFC 6749 defines
//!   `invalid_grant` and `invalid_client` ([`Attempt::exchange`],
//!   [`refresh`], [`RefreshError`]), and a token revoked (RFC 7009,
//!   [`revoke`]);
//! - an ID token checked against the issuer's published keys with `ring`
//!   ([`validate_id_token`]), and the bearer header ([`bearer`]).
//!
//! [`discovery`] finds a protected resource's authorization server (RFC 9728, RFC
//! 8414, OpenID Connect discovery) and registers a client with it (RFC 7591), each
//! fetch held to what a remote server may name: HTTPS, no redirect, a bounded
//! document, and no private, loopback or link-local address unless the resource
//! itself is at one. Nothing here is MCP's: where a `401` comes from, and reading
//! its `WWW-Authenticate`, stay in `oath-extensions`, which may not depend on this
//! crate.
//!
//! Every token, code, verifier and client secret is a [`Secret`]: it never
//! prints, and nothing here logs a request. An error names a code or a
//! status, never material.

use std::time::Duration;

use base64::Engine as _;
use http::{HeaderName, HeaderValue};
use oath_core::secret::Secret;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::http::{HttpResponse, HttpTransport, Reach, TransportError};

/// How long a call to an authorization server may take. **Provisional**:
/// its endpoints answer at once; thirty seconds covers a slow network, and
/// a person waiting on a sign-in is told sooner than a turn's own timeout
/// would.
pub const ISSUER_TIMEOUT: Duration = Duration::from_secs(30);

/// How far an ID token's expiry may lie behind the host's clock and still
/// be accepted. **Provisional**: a minute absorbs ordinary clock drift.
pub const CLOCK_LEEWAY_SECONDS: i64 = 60;

/// The random bytes behind each of an attempt's `state`, `nonce` and PKCE
/// verifier: 32 bytes is 43 base64url characters, within PKCE's 43 to 128.
const RANDOM_BYTES: usize = 32;

/// The scope that asks for an ID token, and so for `nonce` and its check.
pub const OPENID: &str = "openid";

/// What a token response is read as beyond its standard members, for a
/// caller that reads none: [`Attempt::exchange`] and [`refresh`] are
/// general over a profile's own members, which OpenAI's has.
pub type Standard = serde::de::IgnoredAny;

/// An authorization server's endpoints, as a profile fixes them or as its
/// metadata gives them ([`discovery`], RFC 8414).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationServer {
    /// The `iss` an ID token must carry.
    pub issuer: String,
    /// Where a browser is sent to sign in.
    pub authorization_endpoint: String,
    /// Where a code is exchanged and access renewed.
    pub token_endpoint: String,
    /// Where a token is revoked, where the server offers revocation.
    pub revocation_endpoint: Option<String>,
    /// The server's signing keys, where it publishes them.
    pub jwks_uri: Option<String>,
    /// Where the host's requests to it may connect: anywhere over HTTPS for
    /// a profile's fixed endpoints, as OpenAI's; public addresses, and the
    /// local classes its integration is in, for endpoints a remote server's
    /// metadata named.
    pub reach: Reach,
    /// Whether it says it names itself in every callback, RFC 9207's
    /// `authorization_response_iss_parameter_supported` in its metadata: a
    /// callback without `iss` is then refused. One that does not say so is
    /// accepted without, and one that sends `iss` anyway is held to it.
    pub iss_in_callback: bool,
}

/// Why a sign-in step failed. Never carries a token.
#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    /// The issuer could not be reached.
    #[error("the issuer could not be reached: {0}")]
    Transport(#[from] TransportError),
    /// The issuer answered with an error.
    #[error("the issuer answered {status}{}", code.as_ref().map(|c| format!(" ({c})")).unwrap_or_default())]
    Issuer {
        /// The HTTP status.
        status: u16,
        /// The OAuth `error`, when it gave one.
        code: Option<String>,
    },
    /// The issuer's answer was not what the protocol says.
    #[error("the issuer's answer could not be read: {0}")]
    Malformed(String),
    /// The person or the issuer declined.
    #[error("the sign-in was declined: {0}")]
    Denied(String),
    /// The callback was not this attempt's.
    #[error("the callback was not this sign-in's: its state does not match")]
    StateMismatch,
    /// The callback named another authorization server than the one this
    /// attempt asked (RFC 9207): no code is exchanged, since it may be
    /// another server's code meant to be sent where this one would send it.
    #[error(
        "the callback came from another authorization server than the one asked ({0}); no code \
         was exchanged"
    )]
    IssuerMismatch(String),
    /// The authorization server says it names itself in every callback, and
    /// this one did not (RFC 9207): no code is exchanged.
    #[error(
        "the authorization server names itself in every callback, and this one named nobody; no \
         code was exchanged"
    )]
    IssuerMissing,
    /// A new registration's callback named no client: for a profile whose
    /// server issues its client in the callback, as OpenAI's does.
    #[error("the sign-in registered no client; sign in again")]
    NoClientIssued,
    /// A returning sign-in's callback named another client: for a profile
    /// whose server names the client in the callback, as OpenAI's does.
    #[error("the callback named another client than this account's")]
    ClientMismatch,
    /// The ID token did not hold.
    #[error("the ID token does not hold: {0}")]
    IdToken(String),
    /// The operating system's random source failed.
    #[error("no random value could be made")]
    Random,
    /// The authorization server offers no such endpoint.
    #[error("the authorization server offers no {0} endpoint")]
    NotOffered(&'static str),
}

/// Why a renewal failed, sorted by whether the session survives.
#[derive(Debug, thiserror::Error)]
pub enum RefreshError {
    /// The refresh token can no longer be used: the person signs in again.
    #[error("the session can no longer be renewed ({0}); sign in again")]
    Unusable(String),
    /// The client is not one the issuer knows.
    #[error("the issuer does not know this client; sign in again")]
    InvalidClient,
    /// The issuer could not be reached or failed: the tokens are kept.
    #[error("the session could not be renewed now: {0}")]
    Unavailable(String),
}

/// The error RFC 6749 for a grant that can no longer be used: every profile
/// ends a session on it.
pub const INVALID_GRANT: &str = "invalid_grant";

/// Random bytes from the operating system, as base64url without padding.
///
/// # Errors
///
/// Returns [`SignInError::Random`] if the source fails.
pub fn random_text(bytes: usize) -> Result<String, SignInError> {
    use ring::rand::SecureRandom as _;
    let mut buffer = vec![0u8; bytes];
    ring::rand::SystemRandom::new()
        .fill(&mut buffer)
        .map_err(|_| SignInError::Random)?;
    Ok(base64url(&buffer))
}

pub(crate) fn base64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn from_base64url(text: &str) -> Result<Vec<u8>, SignInError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| SignInError::IdToken("not base64url".to_owned()))
}

/// RFC 3986's unreserved characters pass; every other byte is
/// percent-encoded, as both a query and a form body accept.
#[must_use]
pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A query component decoded: `+` as a space and `%XX` as its byte, `None`
/// for a malformed escape or what is not UTF-8.
#[must_use]
pub fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = text.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            other => out.push(other),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

pub(crate) fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

/// How a client proves itself at the token and revocation endpoints, as it
/// was registered (RFC 6749, RFC 7591's `token_endpoint_auth_method`).
#[derive(Debug)]
pub enum ClientAuthentication {
    /// A public client, `none`: its identifier alone, in the form.
    None,
    /// `client_secret_post`: its identifier and secret in the form.
    SecretPost(Secret),
    /// `client_secret_basic`: its identifier and secret in an
    /// `Authorization: Basic` header marked sensitive, and neither in the
    /// form.
    SecretBasic(Secret),
}

/// A client of an authorization server: issued by OpenAI's registration,
/// named in a binding's configuration, or registered by [`discovery`]
/// (RFC 7591).
#[derive(Debug)]
pub struct Client {
    /// Its identifier.
    pub id: String,
    /// How it proves itself.
    pub authentication: ClientAuthentication,
}

impl Client {
    /// A public client, `id` alone.
    #[must_use]
    pub fn public(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            authentication: ClientAuthentication::None,
        }
    }

    /// What it adds to a form: its identifier, and a secret it posts.
    fn form_pairs(&self) -> Vec<(&str, &str)> {
        match &self.authentication {
            ClientAuthentication::None => vec![("client_id", self.id.as_str())],
            ClientAuthentication::SecretPost(secret) => vec![
                ("client_id", self.id.as_str()),
                ("client_secret", secret.expose_to_send()),
            ],
            ClientAuthentication::SecretBasic(_) => Vec::new(),
        }
    }

    /// The header it sends, for `client_secret_basic`: RFC 6749 identifier and
    /// secret, each form-encoded, joined by a colon.
    fn headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>, SignInError> {
        let ClientAuthentication::SecretBasic(secret) = &self.authentication else {
            return Ok(Vec::new());
        };
        let pair = Secret::new(format!(
            "{}:{}",
            percent_encode(&self.id),
            percent_encode(secret.expose_to_send())
        ));
        // Made at its full length at once, so no copy is left behind a
        // reallocation, and wiped when dropped.
        let length = 6 + pair.expose_to_send().len().div_ceil(3) * 4;
        let mut text = String::with_capacity(length);
        text.push_str("Basic ");
        base64::engine::general_purpose::STANDARD.encode_string(pair.expose_to_send(), &mut text);
        let encoded = Secret::new(text);
        let mut value = HeaderValue::from_str(encoded.expose_to_send()).map_err(|_| {
            SignInError::Malformed("a client secret no header can carry".to_owned())
        })?;
        value.set_sensitive(true);
        Ok(vec![(http::header::AUTHORIZATION, value)])
    }
}

/// What an attempt asks the authorization server for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    /// The client asking.
    pub client_id: String,
    /// The scopes asked for, in order; none sends no `scope`.
    pub scopes: Vec<String>,
    /// The resource the tokens are for (RFC 8707), sent in the request and
    /// in every token request.
    pub resource: Option<String>,
    /// A profile's own parameters, sent after the client's identifier and
    /// before the standard ones: OpenAI's registration and consent.
    pub parameters: Vec<(String, String)>,
}

impl AuthorizationRequest {
    /// Whether it asks for an ID token, and so sends a `nonce`.
    #[must_use]
    pub fn asks_openid(&self) -> bool {
        self.scopes.iter().any(|s| s == OPENID)
    }
}

/// One authorization attempt: its fresh values, kept until its callback.
#[derive(Debug)]
pub struct Attempt {
    /// The exact callback, sent with the request and the exchange.
    pub redirect_uri: String,
    /// Checked against the callback's.
    pub state: String,
    /// Sent, and checked against the ID token's, only when the request asks
    /// for `openid`; made with every attempt, as `state` is.
    pub nonce: String,
    pub(crate) verifier: Secret,
}

impl Attempt {
    /// A new attempt returning to `127.0.0.1` on `port` at `path`, RFC
    /// 8252's loopback redirect.
    ///
    /// # Errors
    ///
    /// Returns [`SignInError::Random`] if no random value could be made.
    pub fn loopback(port: u16, path: &str) -> Result<Self, SignInError> {
        Ok(Self {
            redirect_uri: format!("http://127.0.0.1:{port}{path}"),
            state: random_text(RANDOM_BYTES)?,
            nonce: random_text(RANDOM_BYTES)?,
            verifier: Secret::new(random_text(RANDOM_BYTES)?),
        })
    }

    /// PKCE's `S256` challenge of this attempt's verifier.
    #[must_use]
    pub fn challenge(&self) -> String {
        use sha2::Digest as _;
        base64url(&sha2::Sha256::digest(
            self.verifier.expose_to_send().as_bytes(),
        ))
    }

    /// The `nonce` an ID token from this attempt is checked against: this
    /// attempt's when `request` asks for `openid`, none otherwise.
    #[must_use]
    pub fn nonce_for(&self, request: &AuthorizationRequest) -> Option<&str> {
        request.asks_openid().then_some(self.nonce.as_str())
    }

    /// The URL a browser opens, asking `server` for `request`. It carries
    /// the attempt's state and challenge, so it is shown to the person and
    /// never logged.
    #[must_use]
    pub fn authorization_url(
        &self,
        server: &AuthorizationServer,
        request: &AuthorizationRequest,
    ) -> Secret {
        let mut pairs: Vec<(&str, &str)> = vec![("client_id", request.client_id.as_str())];
        pairs.extend(
            request
                .parameters
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str())),
        );
        let scope = request.scopes.join(" ");
        let challenge = self.challenge();
        pairs.extend([
            ("response_type", "code"),
            ("redirect_uri", self.redirect_uri.as_str()),
        ]);
        if !scope.is_empty() {
            pairs.push(("scope", scope.as_str()));
        }
        if let Some(resource) = &request.resource {
            pairs.push(("resource", resource.as_str()));
        }
        pairs.push(("state", self.state.as_str()));
        if request.asks_openid() {
            pairs.push(("nonce", self.nonce.as_str()));
        }
        pairs.extend([
            ("code_challenge_method", "S256"),
            ("code_challenge", challenge.as_str()),
        ]);
        let query = pairs
            .iter()
            .map(|(k, v)| format!("{k}={}", percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        // An endpoint's own query is kept, the request's parameters added
        // after it (RFC 6749): a remote server's metadata may name one, as a
        // tenant's policy.
        let endpoint = &server.authorization_endpoint;
        let separator = match endpoint.split_once('?') {
            None => "?",
            Some((_, own)) if own.is_empty() || own.ends_with('&') => "",
            Some(_) => "&",
        };
        Secret::new(format!("{endpoint}{separator}{query}"))
    }

    /// Whether `callback` is this attempt's at `server` and was not
    /// declined: its state first, so nothing else of another attempt's
    /// callback is read; then the authorization server it names, RFC 9207's
    /// `iss`, before anything of it is used, a decline included: one naming
    /// another issuer is refused, and so is one naming none from a server that
    /// says it names itself in every callback. The issuer is compared exactly,
    /// as RFC 8414 compares it.
    ///
    /// # Errors
    ///
    /// Returns [`SignInError::StateMismatch`] for another attempt's
    /// callback, [`SignInError::IssuerMismatch`] or
    /// [`SignInError::IssuerMissing`] for one whose issuer does not hold, and
    /// [`SignInError::Denied`] for a declined one.
    pub fn check(
        &self,
        callback: &Callback,
        server: &AuthorizationServer,
    ) -> Result<(), SignInError> {
        if callback.state.as_deref() != Some(self.state.as_str()) {
            return Err(SignInError::StateMismatch);
        }
        match &callback.iss {
            Some(named) if *named != server.issuer => {
                return Err(SignInError::IssuerMismatch(named.clone()));
            }
            None if server.iss_in_callback => return Err(SignInError::IssuerMissing),
            _ => {}
        }
        if let Some(error) = &callback.error {
            return Err(SignInError::Denied(error.clone()));
        }
        Ok(())
    }

    /// The code of `callback`, once [`Attempt::check`] holds at `server`.
    ///
    /// # Errors
    ///
    /// As [`Attempt::check`], and [`SignInError::Malformed`] for a callback
    /// with no code.
    pub fn accept(
        &self,
        callback: &Callback,
        server: &AuthorizationServer,
    ) -> Result<Secret, SignInError> {
        self.check(callback, server)?;
        callback.code()
    }

    /// Whether `callback` carries this attempt's state: what a wait for the
    /// browser takes as its callback, every other request to the callback's
    /// path answered as not this sign-in while the wait goes on.
    #[must_use]
    pub fn is_for(&self, callback: &Callback) -> bool {
        callback.state.as_deref() == Some(self.state.as_str())
    }

    /// Exchange `code` for tokens at `server`, as `client`, for `resource`;
    /// `X` is what a profile reads of the response beyond its standard
    /// members ([`Standard`] for none).
    ///
    /// # Errors
    ///
    /// Returns [`SignInError`] when the issuer refuses or cannot be reached.
    pub async fn exchange<X: DeserializeOwned>(
        &self,
        transport: &dyn HttpTransport,
        server: &AuthorizationServer,
        client: &Client,
        code: &Secret,
        resource: Option<&str>,
    ) -> Result<(Tokens, X), SignInError> {
        let mut pairs = vec![("grant_type", "authorization_code")];
        pairs.extend(client.form_pairs());
        pairs.extend([
            ("code", code.expose_to_send()),
            ("code_verifier", self.verifier.expose_to_send()),
            ("redirect_uri", self.redirect_uri.as_str()),
        ]);
        if let Some(resource) = resource {
            pairs.push(("resource", resource));
        }
        let response = post_form(
            transport,
            &server.token_endpoint,
            client.headers()?,
            form(&pairs),
            server.reach,
        )
        .await?;
        if response.status != 200 {
            return Err(issuer_error(response.status, &response.body));
        }
        Tokens::read_with(&response.body)
    }
}

/// What came back to the loopback callback.
#[derive(Debug, Default)]
pub struct Callback {
    /// The authorization code.
    pub code: Option<Secret>,
    /// The state it carries back.
    pub state: Option<String>,
    /// An OAuth error, when the person or the issuer declined.
    pub error: Option<String>,
    /// The granted scopes, when the callback names them.
    pub scope: Option<String>,
    /// The authorization server that sent it, RFC 9207's `iss`, when it
    /// names one.
    pub iss: Option<String>,
}

impl Callback {
    /// The callback in `target`, a request's path and query: `None` unless
    /// the path is `path` and every parameter decodes.
    #[must_use]
    pub fn read(target: &str, path: &str) -> Option<Self> {
        Self::read_with(target, path, |_, _| {})
    }

    /// As [`Callback::read`], each parameter it does not know handed to
    /// `other` by name, for a profile that reads one of its own.
    pub fn read_with(
        target: &str,
        path: &str,
        mut other: impl FnMut(&str, String),
    ) -> Option<Self> {
        let (at, query) = target.split_once('?').unwrap_or((target, ""));
        if at != path {
            return None;
        }
        let mut out = Self::default();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode(value)?;
            match percent_decode(key)?.as_str() {
                "code" => out.code = Some(Secret::new(value)),
                "state" => out.state = Some(value),
                "error" => out.error = Some(value),
                "scope" => out.scope = Some(value),
                "iss" => out.iss = Some(value),
                unknown => other(unknown, value),
            }
        }
        Some(out)
    }

    /// A copy of its code.
    ///
    /// # Errors
    ///
    /// Returns [`SignInError::Malformed`] when it carries none.
    pub fn code(&self) -> Result<Secret, SignInError> {
        self.code
            .as_ref()
            .map(|c| Secret::new(c.expose_to_send().to_owned()))
            .ok_or_else(|| SignInError::Malformed("the callback carries no code".to_owned()))
    }
}

/// What a token endpoint answers, its standard members (RFC 6749).
#[derive(Debug)]
pub struct Tokens {
    /// The access token.
    pub access: Secret,
    /// The refresh token, when one was issued.
    pub refresh: Option<Secret>,
    /// The ID token, when one was issued.
    pub id_token: Option<Secret>,
    /// How long the access token lives, in seconds, when the server says.
    pub expires_in: Option<u64>,
    /// The granted scopes, as the response names them; none when it names
    /// none.
    pub scopes: Vec<String>,
}

#[derive(Deserialize)]
struct TokenBody {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
}

impl Tokens {
    /// The standard members of `body`, and what `X` reads of it beside them.
    ///
    /// # Errors
    ///
    /// Returns [`SignInError::Malformed`] for a body that is not a token
    /// response, a token type other than bearer, or an empty access token.
    pub fn read_with<X: DeserializeOwned>(body: &[u8]) -> Result<(Self, X), SignInError> {
        let parsed: TokenBody = serde_json::from_slice(body)
            .map_err(|_| SignInError::Malformed("not a token response".to_owned()))?;
        let more: X = serde_json::from_slice(body)
            .map_err(|_| SignInError::Malformed("not a token response".to_owned()))?;
        if parsed
            .token_type
            .as_deref()
            .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
        {
            return Err(SignInError::Malformed("not a bearer token".to_owned()));
        }
        if parsed.access_token.is_empty() {
            return Err(SignInError::Malformed("an empty access token".to_owned()));
        }
        Ok((
            Self {
                access: Secret::new(parsed.access_token),
                refresh: parsed
                    .refresh_token
                    .filter(|t| !t.is_empty())
                    .map(Secret::new),
                id_token: parsed.id_token.filter(|t| !t.is_empty()).map(Secret::new),
                expires_in: parsed.expires_in,
                scopes: parsed
                    .scope
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect(),
            },
            more,
        ))
    }
}

/// Renew access at `server` with `refresh`, as `client`, for `resource`.
/// `invalid_grant` ends the session, and so does each of `ending`, a
/// profile's own codes for a refresh token that can no longer be used;
/// `invalid_client` says the client is unknown; anything else keeps it.
///
/// # Errors
///
/// Returns [`RefreshError`], sorted by whether the session survives.
pub async fn refresh<X: DeserializeOwned>(
    transport: &dyn HttpTransport,
    server: &AuthorizationServer,
    client: &Client,
    refresh: &Secret,
    resource: Option<&str>,
    ending: &[&str],
) -> Result<(Tokens, X), RefreshError> {
    let mut pairs = vec![("grant_type", "refresh_token")];
    pairs.extend(client.form_pairs());
    pairs.push(("refresh_token", refresh.expose_to_send()));
    if let Some(resource) = resource {
        pairs.push(("resource", resource));
    }
    let headers = client
        .headers()
        .map_err(|e| RefreshError::Unavailable(e.to_string()))?;
    let response = post_form(
        transport,
        &server.token_endpoint,
        headers,
        form(&pairs),
        server.reach,
    )
    .await
    .map_err(|e| RefreshError::Unavailable(e.to_string()))?;
    if response.status == 200 {
        return Tokens::read_with(&response.body)
            .map_err(|e| RefreshError::Unavailable(e.to_string()));
    }
    match oauth_error(&response.body) {
        Some(code) if code == INVALID_GRANT || ending.contains(&code.as_str()) => {
            Err(RefreshError::Unusable(code))
        }
        Some(code) if code == "invalid_client" => Err(RefreshError::InvalidClient),
        code => Err(RefreshError::Unavailable(issuer_error_text(
            response.status,
            code.as_deref(),
        ))),
    }
}

/// Revoke `token`, of the kind `hint` names, at `server`'s revocation
/// endpoint, as `client` (RFC 7009). An empty `200` is success, a token
/// already invalid included.
///
/// # Errors
///
/// Returns [`SignInError::NotOffered`] when the server offers no
/// revocation, sending nothing, and [`SignInError`] when it refuses or
/// cannot be reached.
pub async fn revoke(
    transport: &dyn HttpTransport,
    server: &AuthorizationServer,
    client: &Client,
    token: &Secret,
    hint: &str,
) -> Result<(), SignInError> {
    let endpoint = server
        .revocation_endpoint
        .as_deref()
        .ok_or(SignInError::NotOffered("revocation"))?;
    let mut pairs = vec![("token", token.expose_to_send()), ("token_type_hint", hint)];
    pairs.extend(client.form_pairs());
    let response = post_form(
        transport,
        endpoint,
        client.headers()?,
        form(&pairs),
        server.reach,
    )
    .await?;
    if response.status == 200 {
        Ok(())
    } else {
        Err(issuer_error(response.status, &response.body))
    }
}

/// Who an ID token says signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The validated subject.
    pub subject: String,
    /// The email it names, when it does.
    pub email: Option<String>,
}

/// Check `id_token` against `server`'s published keys, its issuer, its
/// audience `client`, its expiry at `now_unix`, and, at a sign-in that
/// asked for `openid`, the attempt's `nonce`.
///
/// # Errors
///
/// Returns [`SignInError::IdToken`] for a token that does not hold or a
/// server that publishes no keys, and [`SignInError`] when the keys cannot
/// be fetched.
pub async fn validate_id_token(
    transport: &dyn HttpTransport,
    server: &AuthorizationServer,
    id_token: &Secret,
    client: &str,
    nonce: Option<&str>,
    now_unix: i64,
) -> Result<Identity, SignInError> {
    let bad = |why: &str| SignInError::IdToken(why.to_owned());
    let token = id_token.expose_to_send();
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("not a signed token"));
    };
    #[derive(Deserialize)]
    struct Header {
        alg: String,
        #[serde(default)]
        kid: Option<String>,
    }
    let head: Header = serde_json::from_slice(&from_base64url(header)?)
        .map_err(|_| bad("its header cannot be read"))?;
    if head.alg != "RS256" {
        return Err(bad("it is not signed with RS256"));
    }
    let jwks = server
        .jwks_uri
        .as_deref()
        .ok_or_else(|| bad("the issuer publishes no keys"))?;
    let keys = fetch_keys(transport, jwks, server.reach).await?;
    // The key the header names, or, naming none, any the issuer publishes.
    let candidates: Vec<&Jwk> = keys
        .iter()
        .filter(|k| head.kid.is_none() || k.kid == head.kid)
        .collect();
    if candidates.is_empty() {
        return Err(bad("no published key signed it"));
    }
    let signed = &token[..header.len() + 1 + claims.len()];
    let signature = from_base64url(signature)?;
    let mut verified = false;
    for key in candidates {
        let public = ring::signature::RsaPublicKeyComponents {
            n: from_base64url(&key.n)?,
            e: from_base64url(&key.e)?,
        };
        if public
            .verify(
                &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                signed.as_bytes(),
                &signature,
            )
            .is_ok()
        {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(bad("its signature does not verify"));
    }
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
        sub: String,
        aud: serde_json::Value,
        exp: i64,
        #[serde(default)]
        nonce: Option<String>,
        #[serde(default)]
        email: Option<String>,
    }
    let claims: Claims = serde_json::from_slice(&from_base64url(claims)?)
        .map_err(|_| bad("its claims cannot be read"))?;
    if claims.iss != server.issuer {
        return Err(bad("another issuer issued it"));
    }
    let audience = match &claims.aud {
        serde_json::Value::String(one) => one == client,
        serde_json::Value::Array(many) => many.iter().any(|a| a.as_str() == Some(client)),
        _ => false,
    };
    if !audience {
        return Err(bad("it was issued to another client"));
    }
    if claims.exp + CLOCK_LEEWAY_SECONDS < now_unix {
        return Err(bad("it has expired"));
    }
    if let Some(nonce) = nonce
        && claims.nonce.as_deref() != Some(nonce)
    {
        return Err(bad("its nonce is not this sign-in's"));
    }
    if claims.sub.is_empty() {
        return Err(bad("it names no subject"));
    }
    Ok(Identity {
        subject: claims.sub,
        email: claims.email,
    })
}

#[derive(Deserialize)]
struct Jwk {
    #[serde(default)]
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
}

async fn fetch_keys(
    transport: &dyn HttpTransport,
    jwks: &str,
    reach: Reach,
) -> Result<Vec<Jwk>, SignInError> {
    #[derive(Deserialize)]
    struct Set {
        keys: Vec<Jwk>,
    }
    let response = transport
        .get(jwks, Vec::new(), ISSUER_TIMEOUT, reach)
        .await?;
    if response.status != 200 {
        return Err(issuer_error(response.status, &response.body));
    }
    let set: Set = serde_json::from_slice(&response.body)
        .map_err(|_| SignInError::Malformed("not a key set".to_owned()))?;
    Ok(set.keys.into_iter().filter(|k| k.kty == "RSA").collect())
}

/// The `Authorization` header carrying `access`, marked sensitive.
///
/// # Errors
///
/// Returns [`SignInError::Malformed`] for a token no header can carry.
pub fn bearer(access: &Secret) -> Result<(HeaderName, HeaderValue), SignInError> {
    let mut value = HeaderValue::from_str(&format!("Bearer {}", access.expose_to_send()))
        .map_err(|_| SignInError::Malformed("an access token no header can carry".to_owned()))?;
    value.set_sensitive(true);
    Ok((http::header::AUTHORIZATION, value))
}

pub(crate) async fn post_form(
    transport: &dyn HttpTransport,
    url: &str,
    mut headers: Vec<(HeaderName, HeaderValue)>,
    body: Vec<u8>,
    reach: Reach,
) -> Result<HttpResponse, SignInError> {
    headers.insert(
        0,
        (
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        ),
    );
    Ok(transport
        .post(url, headers, body, ISSUER_TIMEOUT, reach)
        .await?)
}

/// The OAuth `error` of a response body: RFC 6749's string, or OpenAI's
/// object with a `code`, only when it is a short identifier.
pub(crate) fn oauth_error(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    value
        .get("error")
        .and_then(|e| {
            e.as_str()
                .map(str::to_owned)
                .or_else(|| e.get("code").and_then(|c| c.as_str()).map(str::to_owned))
        })
        .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

pub(crate) fn issuer_error(status: u16, body: &[u8]) -> SignInError {
    SignInError::Issuer {
        status,
        code: oauth_error(body),
    }
}

fn issuer_error_text(status: u16, code: Option<&str>) -> String {
    code.map_or_else(
        || format!("the issuer answered {status}"),
        |c| format!("the issuer answered {status} ({c})"),
    )
}

pub mod discovery;

#[cfg(any(test, feature = "test-issuer"))]
pub mod testing;

#[cfg(test)]
mod tests;
