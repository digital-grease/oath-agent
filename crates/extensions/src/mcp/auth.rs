//! What a remote MCP server's `401` and `403` say, and the credential an
//! HTTP transport sends.
//!
//! The MCP specification's server answers a request it will not serve with
//! `401` and a `WWW-Authenticate` challenge naming its protected resource
//! metadata (RFC 9728), or with `403` and `insufficient_scope` (RFC 6750). Both
//! refuse before acting, so neither is an ambiguous effect. This module reads
//! the challenge ([`Challenge`]) and says what the transport does with the
//! credential a [`CredentialSupply`] gives it: a `401` is told to the supply,
//! which may renew once, and the request is sent once more; a second `401`, a
//! renewal that cannot be made, or a `403` asking more scope surface as needing
//! a sign-in ([`SignInNeeded`]). Nothing here speaks OAuth: renewing is the
//! runtime's, over `oath_inference::oauth`, which this crate may not depend on.

use std::sync::Arc;

use async_trait::async_trait;
use oath_core::secret::Secret;

use super::jsonrpc::McpError;

/// The longest challenge parameter kept. **Provisional**: a metadata URL or
/// a scope list is a few hundred bytes; a server cannot make the host keep
/// a page of it.
pub const MAX_CHALLENGE_VALUE: usize = 2048;

/// What a `WWW-Authenticate` challenge asks, its `Bearer` parameters the
/// host reads: never a token, and each bounded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Challenge {
    /// RFC 9728 `resource_metadata`: where the server's protected resource
    /// metadata is, an `https` or `http` URL.
    pub resource_metadata: Option<String>,
    /// RFC 6750 `scope`: the scopes the request needs.
    pub scope: Option<String>,
    /// RFC 6750 `error`: `invalid_token`, `insufficient_scope` and the rest, an
    /// identifier.
    pub error: Option<String>,
}

/// The `error` a `403` names when the request needs more scope.
pub const INSUFFICIENT_SCOPE: &str = "insufficient_scope";

impl Challenge {
    /// The `Bearer` challenge in `header`, a `WWW-Authenticate` value;
    /// empty when there is none, or it cannot be read. A parameter that is
    /// too long or not of its form is dropped, not kept in part.
    #[must_use]
    pub fn parse(header: Option<&str>) -> Self {
        let Some(header) = header else {
            return Self::default();
        };
        let mut out = Self::default();
        for (scheme, params) in challenges(header) {
            if !scheme.eq_ignore_ascii_case("bearer") {
                continue;
            }
            for (name, value) in params {
                if value.is_empty() || value.len() > MAX_CHALLENGE_VALUE {
                    continue;
                }
                let url = value.starts_with("https://") || value.starts_with("http://");
                let visible = !value.chars().any(|c| c.is_whitespace() || c.is_control());
                match name.to_ascii_lowercase().as_str() {
                    "resource_metadata" if url && visible => {
                        out.resource_metadata = Some(value);
                    }
                    "scope"
                        if value
                            .bytes()
                            .all(|b| b == b' ' || (0x21..=0x7e).contains(&b)) =>
                    {
                        out.scope = Some(value);
                    }
                    "error"
                        if value.len() <= 64
                            && value
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
                    {
                        out.error = Some(value);
                    }
                    _ => {}
                }
            }
            break;
        }
        out
    }

    /// The scopes it asks for, in its order.
    #[must_use]
    pub fn scopes(&self) -> Vec<String> {
        self.scope
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    }

    /// Whether it says the request needs more scope.
    #[must_use]
    pub fn wants_more_scope(&self) -> bool {
        self.error.as_deref() == Some(INSUFFICIENT_SCOPE)
    }
}

/// The challenges in a `WWW-Authenticate` value (RFC 9110): each scheme with
/// its parameters, a quoted value unescaped. A token68 is read past.
fn challenges(header: &str) -> Vec<(String, Vec<(String, String)>)> {
    let bytes = header.as_bytes();
    let mut i = 0;
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let skip = |i: &mut usize, set: &[u8]| {
        while *i < bytes.len() && set.contains(&bytes[*i]) {
            *i += 1;
        }
    };
    while i < bytes.len() {
        skip(&mut i, b" \t,");
        let start = i;
        while i < bytes.len() && token(bytes[i]) {
            i += 1;
        }
        if start == i {
            // Not a token where one belongs: the rest is unreadable.
            break;
        }
        let word = &header[start..i];
        let mut j = i;
        skip(&mut j, b" \t");
        if j < bytes.len() && bytes[j] == b'=' && !out.is_empty() {
            // A parameter of the current challenge.
            j += 1;
            skip(&mut j, b" \t");
            let value = if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                let mut value = String::new();
                while j < bytes.len() && bytes[j] != b'"' {
                    if bytes[j] == b'\\' && j + 1 < bytes.len() {
                        j += 1;
                    }
                    let ch = header[j..].chars().next().unwrap_or('\u{fffd}');
                    value.push(ch);
                    j += ch.len_utf8();
                }
                j += 1;
                value
            } else {
                let value_start = j;
                while j < bytes.len() && bytes[j] != b',' && !bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                header[value_start..j].to_owned()
            };
            if let Some((_, params)) = out.last_mut() {
                params.push((word.to_owned(), value));
            }
            i = j;
        } else {
            // A new scheme; a token68 after it is read past.
            out.push((word.to_owned(), Vec::new()));
            i = j;
            let t68 = i;
            while i < bytes.len() && (token(bytes[i]) || bytes[i] == b'/') {
                i += 1;
            }
            let mut k = i;
            skip(&mut k, b" \t");
            if k < bytes.len() && bytes[k] == b'=' {
                // It was a parameter's name after all.
                i = t68;
            } else {
                skip(&mut i, b"=");
            }
        }
    }
    out
}

/// Why a remote MCP server needs its person to sign in, or to consent to
/// more, before it serves the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInReason {
    /// No session is kept for the integration, or it is signed out.
    NotSignedIn,
    /// The session kept is for another URL, issuer or client than the
    /// integration's configuration names, so it is not used.
    Stale,
    /// The session could not be renewed: its refresh token is spent or
    /// refused, or it had none.
    RenewalFailed,
    /// The server refused the access token again after a renewal.
    Refused,
    /// The server asks for more scope than the session was granted.
    MoreConsent,
}

/// A call that needs its person to sign in: definite, since the server
/// refused before acting or nothing was sent; the runtime holds a model's
/// call until the person signs in or declines. Never carries a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInNeeded {
    /// The integration, by its configured name.
    pub integration: String,
    /// Why.
    pub reason: SignInReason,
    /// The scopes a new sign-in would ask for: those granted and those the
    /// challenge asks, for more consent; else those the challenge names.
    pub scopes: Vec<String>,
    /// The server's challenge, when it gave one.
    pub challenge: Challenge,
    /// What the person is told, naming no material.
    pub detail: String,
}

impl std::fmt::Display for SignInNeeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "integration {} needs its person to sign in: {}; sign in with `oath extension login \
             {}` or from the shell or an editor",
            self.integration, self.detail, self.integration
        )
    }
}

/// Where an HTTP transport's credential comes from, at each request: a
/// configured key, read where `secrets.use` is checked, or an OAuth session,
/// renewed as it is used.
#[async_trait]
pub trait CredentialSupply: Send + Sync {
    /// The credential for one request.
    ///
    /// # Errors
    ///
    /// Returns [`McpError`] when none can be had: not held, not signed in,
    /// or not renewable now.
    async fn credential(&self) -> Result<Secret, McpError>;

    /// The server refused `sent` with a `401` carrying `challenge`. `Ok`
    /// when a fresh credential is ready to send the request once more.
    ///
    /// # Errors
    ///
    /// Returns [`McpError`] for a refusal nothing can cure: a key, or a
    /// session that could not be renewed.
    async fn refused(&self, sent: &Secret, challenge: &Challenge) -> Result<(), McpError>;

    /// What a second `401`, after the credential was renewed, is.
    fn refused_again(&self, challenge: Challenge) -> McpError;

    /// What a `403` asking more scope is.
    fn more_scope(&self, challenge: Challenge) -> McpError;
}

/// A transport's credential supply.
pub type CredentialSupplier = Arc<dyn CredentialSupply>;

/// A configured key, read at each request by `read`; nothing renews it, so
/// a server's refusal of it is final.
pub struct KeySupply<F>(pub F);

impl<F> std::fmt::Debug for KeySupply<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeySupply").finish_non_exhaustive()
    }
}

#[async_trait]
impl<F> CredentialSupply for KeySupply<F>
where
    F: Fn() -> Result<Secret, McpError> + Send + Sync,
{
    async fn credential(&self) -> Result<Secret, McpError> {
        (self.0)()
    }

    async fn refused(&self, _sent: &Secret, challenge: &Challenge) -> Result<(), McpError> {
        Err(self.refused_again(challenge.clone()))
    }

    fn refused_again(&self, challenge: Challenge) -> McpError {
        McpError::Unauthorized(challenge)
    }

    fn more_scope(&self, challenge: Challenge) -> McpError {
        McpError::Forbidden(challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9728 and RFC 6750: the Bearer challenge's resource_metadata, scope
    // and error, quoted or not, beside another scheme's.
    #[test]
    fn a_bearer_challenge_is_read_and_another_schemes_is_not() {
        let challenge = Challenge::parse(Some(
            r#"Basic realm="x", Bearer realm="mcp", error="invalid_token", error_description="The access token expired", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="issues:read issues:write""#,
        ));
        assert_eq!(
            challenge.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource/mcp")
        );
        assert_eq!(challenge.error.as_deref(), Some("invalid_token"));
        assert_eq!(challenge.scopes(), vec!["issues:read", "issues:write"]);
        let unquoted = Challenge::parse(Some("bearer error=insufficient_scope, scope=admin"));
        assert!(unquoted.wants_more_scope());
        assert_eq!(unquoted.scopes(), vec!["admin"]);
        assert_eq!(
            Challenge::parse(Some("Basic realm=\"x\"")),
            Challenge::default()
        );
        assert_eq!(Challenge::parse(None), Challenge::default());
        assert_eq!(Challenge::parse(Some("Bearer")), Challenge::default());
        let t68 = Challenge::parse(Some("Negotiate abc123==, Bearer error=\"invalid_token\""));
        assert_eq!(t68.error.as_deref(), Some("invalid_token"));
    }

    // What a server says is bounded and of its form, or dropped; never kept in
    // part.
    #[test]
    fn a_challenges_parameters_are_bounded_and_of_their_form() {
        let long = "x".repeat(MAX_CHALLENGE_VALUE + 1);
        let challenge = Challenge::parse(Some(&format!(
            r#"Bearer resource_metadata="https://a/{long}", error="not an id", scope="a	b""#
        )));
        assert_eq!(challenge, Challenge::default());
        let not_url = Challenge::parse(Some(r#"Bearer resource_metadata="file:///etc/passwd""#));
        assert_eq!(not_url.resource_metadata, None);
    }
}
