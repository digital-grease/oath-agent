//! Finding a protected resource's authorization server, and registering a
//! client with it.
//!
//! - **The resource's metadata** (RFC 9728): read from the URL a `401`'s
//!   `resource_metadata` named, when one did on the resource's own origin,
//!   and from the well-known URI with the resource's path inserted, then
//!   without it; a named URL on another origin is never fetched. Its `resource`
//!   must be the resource's URL in canonical form, or nothing it says is used.
//! - **The authorization server** is the one the person named, which the
//!   resource must list, or else the first it lists. Its metadata is read
//!   from RFC 8414's well-known URI with the issuer's path inserted, then
//!   from OpenID Connect discovery's (RFC 8414); its `issuer` must be the one
//!   asked for, and it must list `S256` among its PKCE methods.
//! - **A server of the 2025-03-26 revision**, which publishes no resource
//!   metadata, is read at RFC 8414's URI on the resource's own origin, as
//!   that revision says; its endpoints are never assumed.
//! - **Registration** (RFC 7591): a public client, its one loopback
//!   redirect, `authorization_code` and `refresh_token`; a secret the server
//!   issues anyway is returned to be kept with the tokens and sent as the
//!   server registered it.
//!
//! Every fetch is held to what a URL a remote server chose may reach
//! ([`Reach::Public`]): HTTPS, plain HTTP only to loopback when the
//! resource itself is there, no private, loopback or link-local address
//! unless the resource's own URL is one, no redirect followed, and each
//! document at most [`MAX_DOCUMENT_BYTES`]. A redirect, a document past its
//! bound, a mismatched `resource` or `issuer`, and a server without `S256`
//! refuse the whole discovery rather than being passed over, so nothing a
//! hostile server says is used by trying the next address.

use http::HeaderValue;
use oath_core::secret::Secret;
use serde::Deserialize;

use super::{AuthorizationServer, ISSUER_TIMEOUT};
use crate::http::{HttpResponse, HttpTransport, Reach, TransportError, check_reach};

/// The largest metadata document or registration answer read.
/// **Provisional**: metadata is a few kilobytes.
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;

/// RFC 9728's well-known suffix.
pub const PROTECTED_RESOURCE: &str = "/.well-known/oauth-protected-resource";

/// RFC 8414's well-known suffix.
pub const AUTHORIZATION_SERVER: &str = "/.well-known/oauth-authorization-server";

/// OpenID Connect discovery's well-known suffix.
pub const OPENID_CONFIGURATION: &str = "/.well-known/openid-configuration";

/// The name the host registers.
pub const CLIENT_NAME: &str = "oath-agent";

/// The most authorization servers or scopes read from one document.
/// **Provisional**: far more than a resource lists; a padded document
/// cannot make the host keep a long list.
pub const MAX_LISTED: usize = 64;

/// Why a discovery or a registration did not complete. Never carries a
/// token or a client secret.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    /// A fetch could not be made or was refused before it was sent: an
    /// address the request may not reach among them.
    #[error("{what} could not be fetched: {source}")]
    Transport {
        /// What was being fetched.
        what: String,
        /// Why.
        source: TransportError,
    },
    /// The server said something the host will not use: a redirect, a
    /// document past its bound, another resource or issuer, no `S256`.
    #[error("{0}")]
    Refused(String),
    /// A document is not what its specification says.
    #[error("{0}")]
    Malformed(String),
    /// Nothing was found where the specification says to look.
    #[error("{0}")]
    NotFound(String),
}

/// The canonical form of a resource's URL (RFC 8707, the MCP specification's
/// "Canonical Server URI"): its scheme and host lowercased, a lone root path
/// dropped, the rest as written. A URL with a fragment, credentials, no host,
/// or a scheme other than `https` or `http` is not a resource's.
///
/// # Errors
///
/// Returns [`DiscoveryError::Malformed`] naming what is wrong.
pub fn canonical_resource(url: &str) -> Result<String, DiscoveryError> {
    let bad =
        |why: &str| DiscoveryError::Malformed(format!("{url:?} is not a resource's URL: {why}"));
    if url.contains('#') {
        return Err(bad("it has a fragment"));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("it holds a space or a control character"));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| bad("it has no scheme"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(bad("its scheme is neither https nor http"));
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.is_empty() {
        return Err(bad("it names no host"));
    }
    if authority.contains('@') {
        return Err(bad("it carries credentials"));
    }
    let tail = if tail == "/" { "" } else { tail };
    Ok(format!(
        "{scheme}://{}{tail}",
        authority.to_ascii_lowercase()
    ))
}

/// The scheme and authority of a canonical URL, and its path and query.
fn split(url: &str) -> (&str, &str) {
    let after = url.find("://").map_or(0, |i| i + 3);
    let end = url[after..]
        .find(['/', '?'])
        .map_or(url.len(), |i| after + i);
    (&url[..end], &url[end..])
}

/// The well-known URI `suffix` for `base`, inserted between its host and
/// its path and query (RFC 9728, RFC 8414), a terminating slash removed first;
/// and the same without the path, when it has one.
#[must_use]
pub fn well_known(base: &str, suffix: &str) -> Vec<String> {
    let (origin, tail) = split(base);
    let tail = tail.strip_suffix('/').unwrap_or(tail);
    let inserted = format!("{origin}{suffix}{tail}");
    let root = format!("{origin}{suffix}");
    if inserted == root {
        vec![root]
    } else {
        vec![inserted, root]
    }
}

/// Where an authorization server's metadata is read, in order: RFC 8414's
/// URI with the issuer's path inserted, then OpenID Connect discovery's
/// with it inserted and with it appended (RFC 8414); for an issuer with no
/// path, RFC 8414's then OpenID Connect's at its root.
#[must_use]
pub fn server_metadata_urls(issuer: &str) -> Vec<String> {
    let (origin, tail) = split(issuer);
    let tail = tail.strip_suffix('/').unwrap_or(tail);
    if tail.is_empty() {
        return vec![
            format!("{origin}{AUTHORIZATION_SERVER}"),
            format!("{origin}{OPENID_CONFIGURATION}"),
        ];
    }
    vec![
        format!("{origin}{AUTHORIZATION_SERVER}{tail}"),
        format!("{origin}{OPENID_CONFIGURATION}{tail}"),
        format!("{origin}{tail}{OPENID_CONFIGURATION}"),
    ]
}

/// What a protected resource says of itself (RFC 9728), as the host uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedResource {
    /// Its identifier, the resource's canonical URL.
    pub resource: String,
    /// The authorization servers it accepts tokens from, in its order.
    pub authorization_servers: Vec<String>,
    /// The scopes it says it uses.
    pub scopes_supported: Vec<String>,
}

/// What an authorization server says of itself (RFC 8414), as the host uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMetadata {
    /// Its issuer identifier.
    pub issuer: String,
    /// Where a browser is sent to sign in.
    pub authorization_endpoint: String,
    /// Where a code is exchanged and access renewed.
    pub token_endpoint: String,
    /// Where a client registers, where it offers registration.
    pub registration_endpoint: Option<String>,
    /// Where a token is revoked, where it offers revocation.
    pub revocation_endpoint: Option<String>,
    /// Its signing keys, where it publishes them.
    pub jwks_uri: Option<String>,
    /// The scopes it says it supports.
    pub scopes_supported: Vec<String>,
    /// Whether it says it names itself in every callback (RFC 9207's
    /// `authorization_response_iss_parameter_supported`): a callback
    /// without `iss` is then refused.
    pub iss_parameter_supported: bool,
}

impl ServerMetadata {
    /// Its endpoints as the shared client reads them, every request to them
    /// held to `reach`.
    #[must_use]
    pub fn server(&self, reach: Reach) -> AuthorizationServer {
        AuthorizationServer {
            issuer: self.issuer.clone(),
            authorization_endpoint: self.authorization_endpoint.clone(),
            token_endpoint: self.token_endpoint.clone(),
            revocation_endpoint: self.revocation_endpoint.clone(),
            jwks_uri: self.jwks_uri.clone(),
            reach,
            iss_in_callback: self.iss_parameter_supported,
        }
    }
}

/// What discovery found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovered {
    /// The resource's canonical URL: what every request names as its
    /// `resource`.
    pub resource: String,
    /// Its metadata; `None` for a server of the 2025-03-26 revision that
    /// publishes none.
    pub protected: Option<ProtectedResource>,
    /// The authorization server chosen, its metadata checked.
    pub server: ServerMetadata,
}

/// One fetch of a document, bounded, never redirected.
async fn fetch(
    transport: &dyn HttpTransport,
    url: &str,
    what: &str,
    reach: Reach,
) -> Result<HttpResponse, DiscoveryError> {
    let response = transport
        .get_limited(
            url,
            vec![(
                http::header::ACCEPT,
                HeaderValue::from_static("application/json"),
            )],
            ISSUER_TIMEOUT,
            reach,
            MAX_DOCUMENT_BYTES,
        )
        .await
        .map_err(|source| match source {
            TransportError::Read(why) if why.contains("larger than") => {
                DiscoveryError::Refused(format!(
                    "{what} at {url} is larger than {MAX_DOCUMENT_BYTES} bytes; it is not read"
                ))
            }
            source => DiscoveryError::Transport {
                what: format!("{what} at {url}"),
                source,
            },
        })?;
    if (300..400).contains(&response.status) {
        return Err(DiscoveryError::Refused(format!(
            "{what} at {url} redirected; a redirect is never followed"
        )));
    }
    Ok(response)
}

/// A list of strings from a document, at most [`MAX_LISTED`].
fn listed(values: Option<Vec<String>>, what: &str) -> Result<Vec<String>, DiscoveryError> {
    let values = values.unwrap_or_default();
    if values.len() > MAX_LISTED {
        return Err(DiscoveryError::Refused(format!(
            "{what} lists more than {MAX_LISTED}"
        )));
    }
    Ok(values)
}

/// The origin of `url`, its scheme, host and port, lowercased, the port
/// its scheme's own when none is written (`https` 443, `http` 80): what
/// two URLs must share to be one server's. `None` for a URL with no
/// scheme or host, or another scheme.
#[must_use]
pub fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "https" => "443",
        "http" => "80",
        _ => return None,
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    // Credentials are no part of where a request goes.
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let authority = authority.to_ascii_lowercase();
    // A bracketed IPv6 literal holds colons of its own.
    let (host, port) = match authority.rfind(':') {
        Some(at) if !authority[at..].contains(']') => (&authority[..at], &authority[at + 1..]),
        _ => (authority.as_str(), ""),
    };
    if host.is_empty() {
        return None;
    }
    let port = if port.is_empty() { default } else { port };
    Some(format!("{scheme}://{host}:{port}"))
}

/// Whether `a` and `b` are on one origin ([`origin`]); never for a URL
/// with none.
#[must_use]
pub fn same_origin(a: &str, b: &str) -> bool {
    matches!((origin(a), origin(b)), (Some(a), Some(b)) if a == b)
}

/// The host and port of `url` as a person is shown where a request goes:
/// its authority, credentials left out, the port only when it is not its
/// scheme's own. The URL itself when it has none.
#[must_use]
pub fn shown_host(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let authority = authority.to_ascii_lowercase();
    let own = match scheme.to_ascii_lowercase().as_str() {
        "https" => ":443",
        "http" => ":80",
        _ => "",
    };
    match authority.strip_suffix(own) {
        Some(host) if !own.is_empty() && !host.ends_with(':') => host.to_owned(),
        _ => authority,
    }
}

/// Read `resource`'s metadata (RFC 9728): from `named`, the URL a `401`'s
/// `resource_metadata` gave, when given and on the resource's own origin,
/// then from the well-known URI with the resource's path inserted and
/// without it. `None` when none is published.
///
/// A `named` URL on another origin is never fetched: the host falls back to
/// the well-known location at the resource's own origin (RFC 9728).
/// **Judgment** (RFC 9728 does not require it): the host fetches nothing a
/// person did not configure on a server's word alone, and what it fetches must
/// still name the resource.
///
/// # Errors
///
/// Returns [`DiscoveryError`] for a fetch that could not be made, a
/// redirect, a document past its bound or not JSON, a `resource` that is
/// not `resource`, or one naming no authorization server.
pub async fn protected_resource(
    transport: &dyn HttpTransport,
    resource: &str,
    named: Option<&str>,
    reach: Reach,
) -> Result<Option<ProtectedResource>, DiscoveryError> {
    #[derive(Deserialize)]
    struct Document {
        resource: String,
        #[serde(default)]
        authorization_servers: Option<Vec<String>>,
        #[serde(default)]
        scopes_supported: Option<Vec<String>>,
    }
    let mut urls: Vec<String> = named
        .filter(|named| same_origin(named, resource))
        .map(str::to_owned)
        .into_iter()
        .collect();
    for url in well_known(resource, PROTECTED_RESOURCE) {
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    for url in urls {
        let response = fetch(transport, &url, "the resource's metadata", reach).await?;
        if response.status != 200 {
            continue;
        }
        let document: Document = serde_json::from_slice(&response.body).map_err(|_| {
            DiscoveryError::Malformed(format!(
                "the resource's metadata at {url} is not RFC 9728's document"
            ))
        })?;
        // RFC 9728: another resource's metadata is not used at all.
        let theirs = canonical_resource(&document.resource).ok();
        if theirs.as_deref() != Some(resource) {
            return Err(DiscoveryError::Refused(format!(
                "the resource's metadata at {url} is for {:?}, not {resource}; it is not used",
                document.resource
            )));
        }
        let authorization_servers =
            listed(document.authorization_servers, "the resource's metadata")?;
        if authorization_servers.is_empty() {
            return Err(DiscoveryError::Malformed(format!(
                "the resource's metadata at {url} names no authorization server"
            )));
        }
        return Ok(Some(ProtectedResource {
            resource: resource.to_owned(),
            authorization_servers,
            scopes_supported: listed(document.scopes_supported, "the resource's metadata")?,
        }));
    }
    Ok(None)
}

/// Refuse an endpoint a server named that `reach` would not let the host
/// reach: its scheme, and a literal address. A name is judged as it is
/// resolved, when it is fetched.
fn endpoint(url: &str, what: &str, reach: Reach) -> Result<String, DiscoveryError> {
    check_reach(url, reach).map_err(|why| {
        DiscoveryError::Refused(format!(
            "the authorization server's {what}, {url}, is refused: {why}"
        ))
    })?;
    if url.contains('#') {
        return Err(DiscoveryError::Refused(format!(
            "the authorization server's {what}, {url}, has a fragment"
        )));
    }
    Ok(url.to_owned())
}

/// Read the metadata of the authorization server `issuer` (RFC 8414, then
/// OpenID Connect discovery), and check it: its `issuer` is `issuer`, it
/// lists `S256`, and each endpoint is one `reach` permits.
///
/// # Errors
///
/// Returns [`DiscoveryError`] as [`protected_resource`] does, and for a
/// mismatched issuer, no `S256`, an endpoint refused, or no metadata found.
pub async fn authorization_server(
    transport: &dyn HttpTransport,
    issuer: &str,
    reach: Reach,
) -> Result<ServerMetadata, DiscoveryError> {
    #[derive(Deserialize)]
    struct Document {
        issuer: String,
        #[serde(default)]
        authorization_endpoint: Option<String>,
        #[serde(default)]
        token_endpoint: Option<String>,
        #[serde(default)]
        registration_endpoint: Option<String>,
        #[serde(default)]
        revocation_endpoint: Option<String>,
        #[serde(default)]
        jwks_uri: Option<String>,
        #[serde(default)]
        scopes_supported: Option<Vec<String>>,
        #[serde(default)]
        code_challenge_methods_supported: Option<Vec<String>>,
        #[serde(default)]
        authorization_response_iss_parameter_supported: Option<bool>,
    }
    endpoint(issuer, "issuer", reach)?;
    for url in server_metadata_urls(issuer) {
        let response = fetch(
            transport,
            &url,
            "the authorization server's metadata",
            reach,
        )
        .await?;
        if response.status != 200 {
            continue;
        }
        let document: Document = serde_json::from_slice(&response.body).map_err(|_| {
            DiscoveryError::Malformed(format!(
                "the authorization server's metadata at {url} is not RFC 8414's document"
            ))
        })?;
        // RFC 8414: another issuer's metadata is not used at all.
        if document.issuer != issuer {
            return Err(DiscoveryError::Refused(format!(
                "the authorization server's metadata at {url} is {:?}'s, not {issuer}'s; it is \
                 not used",
                document.issuer
            )));
        }
        // PKCE is required, and a server that does not list S256 cannot be
        // shown to support it (provisional, fail closed).
        let methods = listed(
            document.code_challenge_methods_supported,
            "the authorization server's metadata",
        )?;
        if !methods.iter().any(|m| m == "S256") {
            return Err(DiscoveryError::Refused(format!(
                "the authorization server {issuer} does not list S256 among its PKCE methods; \
                 a sign-in without it is refused"
            )));
        }
        let required = |value: Option<String>, what: &str| {
            value.ok_or_else(|| {
                DiscoveryError::Malformed(format!(
                    "the authorization server's metadata at {url} names no {what}"
                ))
            })
        };
        let authorization_endpoint = endpoint(
            &required(document.authorization_endpoint, "authorization endpoint")?,
            "authorization endpoint",
            reach,
        )?;
        let token_endpoint = endpoint(
            &required(document.token_endpoint, "token endpoint")?,
            "token endpoint",
            reach,
        )?;
        let optional = |value: Option<String>, what: &str| {
            value.map(|url| endpoint(&url, what, reach)).transpose()
        };
        return Ok(ServerMetadata {
            issuer: document.issuer,
            authorization_endpoint,
            token_endpoint,
            registration_endpoint: optional(
                document.registration_endpoint,
                "registration endpoint",
            )?,
            revocation_endpoint: optional(document.revocation_endpoint, "revocation endpoint")?,
            jwks_uri: optional(document.jwks_uri, "key set")?,
            scopes_supported: listed(
                document.scopes_supported,
                "the authorization server's metadata",
            )?,
            iss_parameter_supported: document
                .authorization_response_iss_parameter_supported
                .unwrap_or(false),
        });
    }
    Err(DiscoveryError::NotFound(format!(
        "the authorization server {issuer} publishes no metadata where RFC 8414 or OpenID \
         Connect discovery says; its endpoints are never assumed"
    )))
}

/// Discover the authorization server for the resource at `url`: its
/// metadata from `named` or the well-known URIs, the server `wanted` or the
/// first it lists, that server's metadata checked. A resource with no
/// metadata is read as the 2025-03-26 revision's: its own origin is the
/// authorization server, at RFC 8414's URI.
///
/// # Errors
///
/// Returns [`DiscoveryError`] as the steps do, and for `wanted` not among
/// those the resource lists.
pub async fn discover(
    transport: &dyn HttpTransport,
    url: &str,
    named: Option<&str>,
    wanted: Option<&str>,
    reach: Reach,
) -> Result<Discovered, DiscoveryError> {
    let resource = canonical_resource(url)?;
    let protected = protected_resource(transport, &resource, named, reach).await?;
    let issuer = match (&protected, wanted) {
        (Some(protected), Some(wanted)) => {
            let trimmed = |s: &str| s.trim_end_matches('/').to_owned();
            protected
                .authorization_servers
                .iter()
                .find(|listed| trimmed(listed) == trimmed(wanted))
                .cloned()
                .ok_or_else(|| {
                    DiscoveryError::Refused(format!(
                        "the resource does not list the authorization server {wanted} its \
                         binding names; it lists {}",
                        protected.authorization_servers.join(", ")
                    ))
                })?
        }
        // The first the resource lists: one is the common case, and an
        // order is the server's own statement of preference (provisional).
        (Some(protected), None) => protected.authorization_servers[0].clone(),
        (None, wanted) => {
            let (origin, _) = split(&resource);
            if let Some(wanted) = wanted
                && wanted.trim_end_matches('/') != origin
            {
                return Err(DiscoveryError::NotFound(format!(
                    "the resource publishes no protected resource metadata, so its \
                     authorization server can only be its own origin {origin}, not {wanted}"
                )));
            }
            origin.to_owned()
        }
    };
    let server = match authorization_server(transport, &issuer, reach).await {
        Err(DiscoveryError::NotFound(_)) if protected.is_none() => {
            return Err(DiscoveryError::NotFound(format!(
                "{resource} publishes neither protected resource metadata nor authorization \
                 server metadata at its origin; its endpoints are never assumed"
            )));
        }
        other => other?,
    };
    Ok(Discovered {
        resource,
        protected,
        server,
    })
}

/// How a client registered by RFC 7591 proves itself, as the server
/// registered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisteredMethod {
    /// A public client: its identifier alone.
    None,
    /// `client_secret_post`.
    SecretPost,
    /// `client_secret_basic`.
    SecretBasic,
}

impl RegisteredMethod {
    /// Its name in RFC 7591.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SecretPost => "client_secret_post",
            Self::SecretBasic => "client_secret_basic",
        }
    }

    /// It, read from its name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "none" => Some(Self::None),
            "client_secret_post" => Some(Self::SecretPost),
            "client_secret_basic" => Some(Self::SecretBasic),
            _ => None,
        }
    }
}

/// A client the server registered.
pub struct Registered {
    /// Its identifier.
    pub client_id: String,
    /// The secret the server issued anyway, if it did, kept with the tokens.
    pub secret: Option<Secret>,
    /// How it proves itself.
    pub method: RegisteredMethod,
}

impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered")
            .field("client_id", &self.client_id)
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl Registered {
    /// It as the shared client sends it.
    #[must_use]
    pub fn client(&self) -> super::Client {
        client_of(&self.client_id, self.method, self.secret.as_ref())
    }
}

/// The client `id`, proving itself by `method` with `secret`: a public one
/// where it has no secret to send.
#[must_use]
pub fn client_of(id: &str, method: RegisteredMethod, secret: Option<&Secret>) -> super::Client {
    use super::ClientAuthentication;
    let copy = |s: &Secret| Secret::new(s.expose_to_send().to_owned());
    let authentication = match (method, secret) {
        (RegisteredMethod::SecretPost, Some(secret)) => {
            ClientAuthentication::SecretPost(copy(secret))
        }
        (RegisteredMethod::SecretBasic, Some(secret)) => {
            ClientAuthentication::SecretBasic(copy(secret))
        }
        _ => ClientAuthentication::None,
    };
    super::Client {
        id: id.to_owned(),
        authentication,
    }
}

/// Register the host at `endpoint` (RFC 7591) as a public client returning to
/// `redirect_uri`.
///
/// # Errors
///
/// Returns [`DiscoveryError`] for a fetch that could not be made, a
/// redirect, an answer past its bound, a refusal, or an answer that names
/// no client.
pub async fn register(
    transport: &dyn HttpTransport,
    endpoint: &str,
    redirect_uri: &str,
    reach: Reach,
) -> Result<Registered, DiscoveryError> {
    #[derive(Deserialize)]
    struct Answer {
        client_id: String,
        #[serde(default)]
        client_secret: Option<String>,
        #[serde(default)]
        token_endpoint_auth_method: Option<String>,
    }
    let body = serde_json::json!({
        "client_name": CLIENT_NAME,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    let response = transport
        .post(
            endpoint,
            vec![
                (
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ),
                (
                    http::header::ACCEPT,
                    HeaderValue::from_static("application/json"),
                ),
            ],
            body.to_string().into_bytes(),
            ISSUER_TIMEOUT,
            reach,
        )
        .await
        .map_err(|source| DiscoveryError::Transport {
            what: format!("the registration at {endpoint}"),
            source,
        })?;
    if (300..400).contains(&response.status) {
        return Err(DiscoveryError::Refused(format!(
            "the registration at {endpoint} redirected; a redirect is never followed"
        )));
    }
    if response.body.len() > MAX_DOCUMENT_BYTES {
        return Err(DiscoveryError::Refused(format!(
            "the registration's answer is larger than {MAX_DOCUMENT_BYTES} bytes; it is not read"
        )));
    }
    if response.status != 201 && response.status != 200 {
        let code = super::oauth_error(&response.body);
        return Err(DiscoveryError::Refused(format!(
            "the authorization server refused the registration ({}{}); configure a client_id \
             for the binding",
            response.status,
            code.map(|c| format!(", {c}")).unwrap_or_default()
        )));
    }
    let answer: Answer = serde_json::from_slice(&response.body).map_err(|_| {
        DiscoveryError::Malformed("the registration's answer is not RFC 7591's".to_owned())
    })?;
    if answer.client_id.is_empty()
        || answer.client_id.len() > 512
        || !answer.client_id.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(DiscoveryError::Malformed(
            "the registration named no usable client".to_owned(),
        ));
    }
    let secret = answer
        .client_secret
        .filter(|s| !s.is_empty())
        .map(Secret::new);
    // As registered: the method the server answers with, RFC 7591's
    // `client_secret_basic` when it issued a secret and named none.
    let method = match answer.token_endpoint_auth_method.as_deref() {
        Some(named) => RegisteredMethod::parse(named).ok_or_else(|| {
            DiscoveryError::Refused(format!(
                "the registration answered with the client authentication {named:?}, which \
                 this host does not speak"
            ))
        })?,
        None if secret.is_some() => RegisteredMethod::SecretBasic,
        None => RegisteredMethod::None,
    };
    if method != RegisteredMethod::None && secret.is_none() {
        return Err(DiscoveryError::Malformed(
            "the registration named a secret method and issued no secret".to_owned(),
        ));
    }
    Ok(Registered {
        client_id: answer.client_id,
        secret,
        method,
    })
}

#[cfg(test)]
mod tests;
