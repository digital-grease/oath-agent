//! A remote MCP server's OAuth session, kept as a ChatGPT account is: one kind
//! of the shared sign-in store, [`crate::account::SignInStore`].
//!
//! - **The record**, `$XDG_STATE_HOME/oath/oauth/<extension id>.json`,
//!   holds nothing secret: the integration's name and URL, the issuer and
//!   the endpoints its metadata named, the client, the redirect port, the
//!   scopes, when access expires, when it was saved, where the tokens are,
//!   and a digest of who the server said signed in ([`McpSessionRecord`]).
//! - **The tokens**, access, refresh, any ID token and any client secret,
//!   are one secret ([`McpSessionTokens`]) in the Secret Service keyring
//!   under service `oath` and account `mcp:<extension id>`, or a protected
//!   file beside the record.
//! - **One per integration**, keyed by its extension, so two integrations
//!   naming one URL sign in apart; a record whose URL or issuer no longer
//!   matches the integration's configuration is not used
//!   ([`McpSessionRecord::matches`]).
//!
//! Nothing here speaks OAuth; the runtime joins this to
//! `oath_inference::oauth`.

use serde::{Deserialize, Serialize};

use crate::account::{SignInKind, SignInRecord, SignInTokens, TokenPlace};
use crate::credential::Secret;

/// The schema version of an MCP session's record this build writes and
/// reads.
pub const MCP_SESSION_VERSION: u32 = 1;

/// MCP servers' sessions: `oauth/`, and `mcp:<extension id>` in the
/// keyring.
pub const MCP_SESSIONS: SignInKind = SignInKind {
    directory: "oauth",
    keyring_prefix: "mcp",
    valid_name: valid_session_name,
    sealed: false,
};

/// Whether `name` is a session's name: an extension's identity, which
/// holds no `.`, so no record's name is another's tokens' file.
#[must_use]
pub fn valid_session_name(name: &str) -> bool {
    !name.contains('.') && name.parse::<oath_core::ids::ExtensionId>().is_ok()
}

/// How the session's client proves itself at the token and revocation
/// endpoints, as it was configured or registered (RFC 7591's
/// `token_endpoint_auth_method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientMethod {
    /// A public client.
    None,
    /// Its secret in the form.
    ClientSecretPost,
    /// Its secret in an `Authorization: Basic` header.
    ClientSecretBasic,
}

/// What the host keeps about an MCP server's session, none of it secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSessionRecord {
    /// [`MCP_SESSION_VERSION`].
    pub schema_version: u32,
    /// The integration's extension: the name it is kept under.
    pub extension_id: String,
    /// The integration's configured name.
    pub integration: String,
    /// The integration's URL in canonical form: the `resource` its tokens
    /// were asked for, and the one URL the access token is sent to.
    pub resource: String,
    /// The authorization server's issuer identifier.
    pub issuer: String,
    /// Where a browser was sent to sign in.
    pub authorization_endpoint: String,
    /// Where access is renewed.
    pub token_endpoint: String,
    /// Where a token is revoked, where the server offers revocation.
    pub revocation_endpoint: Option<String>,
    /// The server's published keys, where it publishes them.
    pub jwks_uri: Option<String>,
    /// The client.
    pub client_id: String,
    /// How the client proves itself; a secret it needs is kept with the
    /// tokens.
    pub client_method: ClientMethod,
    /// Whether the host registered the client (RFC 7591), rather than the
    /// person configuring it.
    pub client_registered: bool,
    /// The loopback port the client's redirect names.
    pub redirect_port: u16,
    /// The scopes granted at its last sign-in or renewal.
    pub scopes: Vec<String>,
    /// When its access expires, in Unix seconds; absent signed out, or when
    /// the server did not say.
    pub access_expires_at: Option<i64>,
    /// When it was last written, RFC 3339.
    pub saved_at: String,
    /// Where its tokens are; absent while it is signed out.
    pub tokens: Option<TokenPlace>,
    /// The scopes its server last asked a sign-in for, beyond or in place
    /// of those granted: a `403`'s `insufficient_scope` with the scopes
    /// granted, or the scope a refusal named. What the next sign-in asks for
    /// when the binding names none, from the terminal or a client, and what a
    /// waiting call's pending sign-in shows. A sign-in writes a record without
    /// them; absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asked_scopes: Vec<String>,
    /// Who the server says is signed in: a digest of the ID token's issuer
    /// and subject, the server's own words for the account, kept to tell a
    /// later sign-in as another account from one as the same. Never shown or
    /// sent, and not the subject itself. Absent when the server named nobody:
    /// it does not speak OpenID Connect, or gave no ID token; and on a record
    /// kept before this field existed. A renewal leaves it as it is, and signing
    /// out keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

impl McpSessionRecord {
    /// Whether it is a session for `resource` at `issuer`, by `client_id`
    /// where one is configured: a record whose URL, issuer or configured
    /// client no longer matches the integration's configuration is not
    /// used, and the person signs in again. `issuer` is `None` when the binding
    /// names none, and any is then the server's own choice, read at sign-in.
    #[must_use]
    pub fn matches(&self, resource: &str, issuer: Option<&str>, client_id: Option<&str>) -> bool {
        let trimmed = |s: &str| s.trim_end_matches('/').to_owned();
        self.resource == resource
            && issuer.is_none_or(|issuer| trimmed(issuer) == trimmed(&self.issuer))
            && client_id.is_none_or(|client| client == self.client_id && !self.client_registered)
    }
}

impl SignInRecord for McpSessionRecord {
    fn name(&self) -> &str {
        &self.extension_id
    }

    fn check(&self, name: &str) -> Result<(), String> {
        if self.schema_version != MCP_SESSION_VERSION || self.extension_id != name {
            return Err("another version's, or another integration's".to_owned());
        }
        Ok(())
    }

    fn tokens(&self) -> Option<TokenPlace> {
        self.tokens
    }

    fn set_tokens(&mut self, place: Option<TokenPlace>) {
        self.tokens = place;
    }

    fn access_expires_at(&self) -> Option<i64> {
        self.access_expires_at
    }

    fn set_access_expires_at(&mut self, at: Option<i64>) {
        self.access_expires_at = at;
    }

    /// Its tokens and their expiry go; its client and server stay, so a
    /// later sign-in reuses a public client's registration and its port. A
    /// client that proves itself by a secret, which went with the tokens,
    /// registers again.
    fn sign_out(&mut self) {
        self.tokens = None;
        self.access_expires_at = None;
    }
}

/// An MCP session's tokens, kept together as one secret.
pub struct McpSessionTokens {
    /// The access token: sent to the integration's URL alone.
    pub access: Secret,
    /// The refresh token: sent to the token and revocation endpoints alone.
    pub refresh: Option<Secret>,
    /// The ID token, where `openid` was asked; never sent.
    pub id_token: Option<Secret>,
    /// A secret the server issued its registered client anyway.
    pub client_secret: Option<Secret>,
}

impl std::fmt::Debug for McpSessionTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpSessionTokens").finish_non_exhaustive()
    }
}

impl SignInTokens for McpSessionTokens {
    fn to_secret(&self) -> Secret {
        let value = serde_json::json!({
            "access_token": self.access.expose_to_send(),
            "refresh_token": self.refresh.as_ref().map(Secret::expose_to_send),
            "id_token": self.id_token.as_ref().map(Secret::expose_to_send),
            "client_secret": self.client_secret.as_ref().map(Secret::expose_to_send),
        });
        Secret::new(value.to_string())
    }

    fn from_secret(material: &Secret) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Stored {
            access_token: String,
            refresh_token: Option<String>,
            id_token: Option<String>,
            client_secret: Option<String>,
        }
        let stored: Stored = serde_json::from_str(material.expose_to_send())
            .map_err(|_| "not this build's tokens".to_owned())?;
        if stored.access_token.is_empty() {
            return Err("an empty access token".to_owned());
        }
        Ok(Self {
            access: Secret::new(stored.access_token),
            refresh: stored.refresh_token.map(Secret::new),
            id_token: stored.id_token.map(Secret::new),
            client_secret: stored.client_secret.map(Secret::new),
        })
    }

    fn access(&self) -> &Secret {
        &self.access
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::account::{SignInStore, StateDirectory};

    #[derive(Debug, Default)]
    struct MemoryKeyring(std::sync::Mutex<std::collections::BTreeMap<(String, String), String>>);

    impl crate::credential::Keyring for MemoryKeyring {
        fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(service.to_owned(), account.to_owned()))
                .cloned()
                .map(Secret::new))
        }
    }

    impl crate::account::AccountKeyring for MemoryKeyring {
        fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String> {
            self.0.lock().unwrap().insert(
                (service.to_owned(), account.to_owned()),
                material.expose_to_send().to_owned(),
            );
            Ok(())
        }

        fn delete(&self, service: &str, account: &str) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .remove(&(service.to_owned(), account.to_owned()));
            Ok(())
        }
    }

    fn record(id: &str) -> McpSessionRecord {
        McpSessionRecord {
            schema_version: MCP_SESSION_VERSION,
            extension_id: id.to_owned(),
            integration: "tracker".to_owned(),
            resource: "https://mcp.example.com/mcp".to_owned(),
            issuer: "https://auth.example.com".to_owned(),
            authorization_endpoint: "https://auth.example.com/authorize".to_owned(),
            token_endpoint: "https://auth.example.com/token".to_owned(),
            revocation_endpoint: None,
            jwks_uri: None,
            client_id: "c-1".to_owned(),
            client_method: ClientMethod::None,
            client_registered: true,
            redirect_port: 8765,
            scopes: vec!["issues:read".to_owned()],
            access_expires_at: Some(100),
            saved_at: "1970-01-01T00:00:00Z".to_owned(),
            tokens: None,
            asked_scopes: Vec::new(),
            account: None,
        }
    }

    // A record kept before the account was kept reads back with none and writes
    // back its own bytes; one naming its account keeps it.
    #[test]
    fn a_record_kept_before_its_account_reads_back_with_none() {
        let before = serde_json::to_string(&record("extension_x")).unwrap();
        assert!(!before.contains("account"), "{before}");
        let read: McpSessionRecord = serde_json::from_str(&before).unwrap();
        assert_eq!(read.account, None);
        assert_eq!(serde_json::to_string(&read).unwrap(), before);
        let named = McpSessionRecord {
            account: Some("blake3:00".to_owned()),
            ..record("extension_x")
        };
        let written = serde_json::to_string(&named).unwrap();
        let back: McpSessionRecord = serde_json::from_str(&written).unwrap();
        assert_eq!(back.account.as_deref(), Some("blake3:00"));
    }

    // `oauth/<extension id>.json`, its tokens under `mcp:<extension id>`, never
    // another kind's; the record holds nothing secret and the tokens never
    // print.
    #[test]
    fn an_mcp_session_is_kept_under_its_extension_apart_from_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyring::default());
        let store = SignInStore::new(
            StateDirectory::at(dir.path().join("oath")),
            keyring.clone(),
            MCP_SESSIONS,
        );
        let id = oath_core::ids::ExtensionId::generate().to_string();
        let mut kept = record(&id);
        let tokens = McpSessionTokens {
            access: Secret::new("access-material".to_owned()),
            refresh: Some(Secret::new("refresh-material".to_owned())),
            id_token: None,
            client_secret: Some(Secret::new("client-secret-material".to_owned())),
        };
        store
            .save_anywhere(&mut kept, &tokens.to_secret(), TokenPlace::Keyring)
            .unwrap();
        let path = dir.path().join("oath/oauth").join(format!("{id}.json"));
        let text = std::fs::read_to_string(&path).unwrap();
        for material in [
            "access-material",
            "refresh-material",
            "client-secret-material",
        ] {
            assert!(!text.contains(material), "{text}");
            assert!(!format!("{tokens:?}").contains(material));
        }
        assert!(keyring.0.lock().unwrap().contains_key(&(
            crate::account::KEYRING_SERVICE.to_owned(),
            format!("mcp:{id}")
        )));
        let back: McpSessionTokens = store
            .read_tokens(&store.read::<McpSessionRecord>(&id).unwrap().unwrap())
            .unwrap();
        assert_eq!(back.refresh.unwrap().expose_to_send(), "refresh-material");
        // A name that is not an extension's is refused, as a path would be.
        assert!(
            store
                .read::<McpSessionRecord>("../accounts/chatgpt")
                .is_err()
        );
        assert!(!valid_session_name("chatgpt"));
    }

    // A record whose URL, issuer or configured client no longer matches the
    // integration's configuration is not used.
    #[test]
    fn a_record_for_another_url_issuer_or_client_does_not_match() {
        let kept = record("extension_x");
        assert!(kept.matches("https://mcp.example.com/mcp", None, None));
        assert!(kept.matches(
            "https://mcp.example.com/mcp",
            Some("https://auth.example.com/"),
            None
        ));
        assert!(!kept.matches("https://mcp.example.com/other", None, None));
        assert!(!kept.matches(
            "https://mcp.example.com/mcp",
            Some("https://evil.example.com"),
            None
        ));
        // A configured client: the session's must be that one, not one the
        // host registered.
        assert!(!kept.matches("https://mcp.example.com/mcp", None, Some("c-1")));
        let configured = McpSessionRecord {
            client_registered: false,
            ..record("extension_x")
        };
        assert!(configured.matches("https://mcp.example.com/mcp", None, Some("c-1")));
        assert!(!configured.matches("https://mcp.example.com/mcp", None, Some("c-2")));
    }
}
